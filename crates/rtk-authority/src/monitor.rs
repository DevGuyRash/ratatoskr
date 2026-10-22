//! External-key monitor: explicit schedule decisions and bounded HTTPS polling through rtk-net.
use crate::{
    Authority, Error, OperatorCommand, PrincipalRecord, Result,
    error::{denied, missing},
    persistence::key,
};
use rtk_crypto::{KeyClass, KeyStore, StatementClass};
use rtk_proto::{ControllerKeyId, KeyMaterial, Signed, Statement};
use rtk_store::{JournalApplier, JournalStore};
use rtk_types::{DurationMs, HasOutcome, Outcome, Param, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StatusSource {
    OpenPgp { url: String },
    SshForge { url: String },
    PublishedDocument { url: String },
}
impl StatusSource {
    fn url(&self) -> &str {
        match self {
            Self::OpenPgp { url } | Self::SshForge { url } | Self::PublishedDocument { url } => url,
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
pub struct StatusHighWater {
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
/// Bounded durable scheduler page. Registration index entries commit with the watch and KT
/// update, so a crash cannot acknowledge a watch that disappears from the polling driver.
pub struct MonitorPage {
    pub next_cursor: u64,
    pub due: Vec<(PrincipalId, ControllerKeyId)>,
}
/// Separate durable poll health; existing Watch and signed StatusHighWater bytes do not change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorPollStatus {
    pub held: Outcome,
    pub failures: u32,
    pub retry_at: Timestamp,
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
            rtk_net::Destination::parse(source.url())?;
        }
        let id = registration.key.id()?;
        let index_key = key("monitor-index-position", &(binding.principal(), id))?;
        if self.db.raw(index_key).await?.is_none() {
            let count_key = key("monitor-index-count", &())?;
            let count: u64 = self.db.read(count_key).await?.unwrap_or(0);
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
        // A verified renewal starts a fresh polling schedule, including clearing a prior hold.
        tx.changes.push(crate::persistence::Change {
            key: key("monitor-poll-status", &(binding.principal(), id))?,
            after: None,
        });
        let watch = Watch {
            registration,
            binding: binding.binding_id()?,
            validity_start: binding.validity_start(),
            expiry: binding.expiry(),
            high_water: None,
            next_attempt: self.clock.now(),
        };
        let record: PrincipalRecord = self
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
        entry.attributes.retain(
            |a| !matches!(a,rtk_kt::KtAttribute::ExternalKeyRole(b) if b.key_fingerprint==id.0),
        );
        let position: u64 = self.db.read(key("kt-count", &())?).await?.unwrap_or(0);
        entry.attributes.push(rtk_kt::KtAttribute::ExternalKeyRole(
            rtk_kt::ExternalKeyRoleBinding {
                key_fingerprint: id.0.to_vec(),
                role: match binding.role() {
                    rtk_proto::BindingRole::Controller => "controller",
                    rtk_proto::BindingRole::RecoverySigner => "recovery-signer",
                }
                .into(),
                kt_position: position.checked_add(1).ok_or_else(denied)?,
                valid_from: binding.validity_start(),
                expires_at: Some(binding.expiry()),
                revoked_at: None,
                compromised_since: None,
            },
        ));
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
    /// Backfill the additive scheduler index from old journal records in bounded pages.
    /// Watch and Transaction retain their old encodings; only authenticated monitor changes
    /// whose hashed storage key matches their contents enter the new index.
    pub async fn index_legacy_monitors(&self) -> Result<()> {
        if self
            .db
            .read::<bool>(key("monitor-index-migrated", &())?)
            .await?
            == Some(true)
        {
            return Ok(());
        }
        let mut tx = self.begin_write().await?;
        if self
            .db
            .read::<bool>(key("monitor-index-migrated", &())?)
            .await?
            == Some(true)
        {
            return Ok(());
        }
        let cursor_key = key("monitor-index-migration-cursor", &())?;
        let from: u64 = self.db.read(cursor_key).await?.unwrap_or(1);
        let head = self.db.journal.head(self.db.scope).await?;
        let entries = self.db.journal.read_from(self.db.scope, from, 128).await?;
        let mut cursor = from;
        let count_key = key("monitor-index-count", &())?;
        let mut count: u64 = self.db.read(count_key).await?.unwrap_or(0);
        let mut staged = std::collections::BTreeSet::new();
        for entry in entries {
            let transaction: crate::persistence::Transaction =
                crate::persistence::decode(entry.body())?;
            cursor = entry.position().checked_add(1).ok_or_else(denied)?;
            for change in transaction.changes {
                let Some(bytes) = change.after else { continue };
                let Ok(watch) = crate::persistence::decode::<Watch>(&bytes) else {
                    continue;
                };
                let target = (watch.registration.principal, watch.registration.key.id()?);
                if change.key != key("monitor", &target)? || !staged.insert(target) {
                    continue;
                }
                let position_key = key("monitor-index-position", &target)?;
                if self.db.raw(position_key).await?.is_none() {
                    tx.changes.push(
                        self.db
                            .change(key("monitor-index", &count)?, &target)
                            .await?,
                    );
                    tx.changes.push(self.db.change(position_key, &count).await?);
                    count = count.checked_add(1).ok_or_else(denied)?;
                }
            }
        }
        tx.changes.push(self.db.change(count_key, &count).await?);
        tx.changes.push(self.db.change(cursor_key, &cursor).await?);
        if cursor > head.position {
            tx.changes.push(
                self.db
                    .change(key("monitor-index-migrated", &())?, &true)
                    .await?,
            );
        }
        self.db.commit(tx).await
    }
    /// Enumerate a bounded page of authenticated watches due according to the same pure
    /// PollSchedule used by explicit polling. Expired registrations advance the cursor.
    pub async fn monitor_page(&self, from: u64, max: usize) -> Result<MonitorPage> {
        if max == 0 || max > 128 {
            return Err(Error::Refused(Outcome::Malformed));
        }
        self.index_legacy_monitors().await?;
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
        for position in from..end {
            let (principal, id): (PrincipalId, ControllerKeyId) = self
                .db
                .read(key("monitor-index", &position)?)
                .await?
                .ok_or_else(missing)?;
            if self
                .monitor_poll_status(principal, id)
                .await?
                .is_some_and(|status| now < status.retry_at)
            {
                continue;
            }
            let watch = match self
                .db
                .read::<Watch>(key("monitor", &(principal, id))?)
                .await
            {
                Ok(Some(watch)) => watch,
                Ok(None) => continue,
                Err(error) => {
                    self.record_monitor_poll(principal, id, Some(error.outcome()))
                        .await?;
                    continue;
                }
            };
            if now >= watch.validity_start && now < watch.expiry {
                let schedule = poll_schedule(
                    now,
                    watch
                        .high_water
                        .as_ref()
                        .map(|head| head.statement.polled_at),
                    watch.next_attempt,
                    watch.registration.polling,
                );
                match schedule {
                    Ok(schedule) if schedule.due => due.push((principal, id)),
                    Ok(_) => {}
                    Err(error) => {
                        self.record_monitor_poll(principal, id, Some(error.outcome()))
                            .await?
                    }
                }
            }
        }
        Ok(MonitorPage {
            next_cursor: if end == count { 0 } else { end },
            due,
        })
    }
    /// Health is visible even when the underlying binding has expired or been revoked.
    pub async fn monitor_poll_status(
        &self,
        principal: PrincipalId,
        id: ControllerKeyId,
    ) -> Result<Option<MonitorPollStatus>> {
        self.db
            .read(key("monitor-poll-status", &(principal, id))?)
            .await
    }
    /// The polling owner records a fault against this item and continues its bounded pass.
    /// Success removes the health row; failures overwrite one row rather than accumulating traffic.
    pub async fn record_monitor_poll(
        &self,
        principal: PrincipalId,
        id: ControllerKeyId,
        failure: Option<Outcome>,
    ) -> Result<()> {
        let mut tx = self.begin_write().await?;
        if self
            .db
            .raw(key("monitor", &(principal, id))?)
            .await?
            .is_none()
        {
            return Err(missing());
        }
        let storage = key("monitor-poll-status", &(principal, id))?;
        let old: Option<MonitorPollStatus> = self.db.read(storage).await?;
        if let Some(held) = failure {
            let failures = old.map_or(1, |status| status.failures.saturating_add(1));
            let seconds =
                (60u64.saturating_mul(1u64 << failures.min(7).saturating_sub(1))).min(3600);
            let status = MonitorPollStatus {
                held,
                failures,
                retry_at: self
                    .clock
                    .now()
                    .saturating_add(DurationMs::from_secs(seconds)),
            };
            tx.changes.push(self.db.change(storage, &status).await?);
        } else if old.is_some() {
            tx.changes.push(crate::persistence::Change {
                key: storage,
                after: None,
            });
        } else {
            return Ok(());
        }
        self.db.commit(tx).await
    }
    /// Public binding metadata from applied KT and the status monitor, including revocations.
    /// A stale poll is disclosed by its high-water time and never erases a key from a listing.
    pub async fn key_bindings(
        &self,
        principal: PrincipalId,
    ) -> Result<Vec<(rtk_proto::RoleBinding, bool, Option<Timestamp>)>> {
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
            let role = match binding.role.as_str() {
                "controller" => rtk_proto::BindingRole::Controller,
                "recovery-signer" => rtk_proto::BindingRole::RecoverySigner,
                _ => return Err(denied()),
            };
            bindings.push((
                rtk_proto::RoleBinding {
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
                binding.revoked_at.is_some(),
                watch.high_water.map(|value| value.statement.polled_at),
            ));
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
        #[cfg(feature = "openpgp")]
        let mut external_revocation = None;
        for source in &initial.registration.sources {
            let request = rtk_net::HttpRequest::new(
                http::Method::GET,
                rtk_net::Destination::parse(source.url())?,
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
            if matches!(source, StatusSource::OpenPgp { .. }) {
                #[cfg(feature = "openpgp")]
                {
                    let material = initial.registration.key.clone();
                    let revoked = self
                        .compute
                        .submit(move || -> Result<Option<ExternalRevocation>> {
                            if let Some(revocation) = verify_external_revocation(&material, &body)?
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
    async fn require_external_binding(
        &self,
        principal: PrincipalId,
        id: ControllerKeyId,
    ) -> Result<()> {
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
            .ok_or_else(missing)?;
        let position = self.db.read(key("kt-count", &())?).await?.unwrap_or(0);
        rtk_kt::verify_role_binding(binding, position, self.clock.now()).map_err(|_| denied())?;
        Ok(())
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
    /// Anyone may submit a self-authenticating revocation. A revoked source never becomes a
    /// fresh success watermark, and unrelated or forged certificates have no effect.
    #[cfg(feature = "openpgp")]
    pub async fn submit_external_revocation(
        &self,
        principal: PrincipalId,
        id: ControllerKeyId,
        document: Vec<u8>,
    ) -> Result<()> {
        let mut tx = self.begin_kt().await?;
        self.require_external_binding(principal, id).await?;
        let watch: Watch = self
            .db
            .read(key("monitor", &(principal, id))?)
            .await?
            .ok_or_else(missing)?;
        let revocation = self
            .compute
            .submit(move || verify_external_revocation(&watch.registration.key, &document))?
            .await??
            .ok_or_else(denied)?;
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

/// Uses rPGP's cryptographic revocation checks, not a text marker or an HTTP status.
#[cfg(feature = "openpgp")]
pub fn verify_external_revocation(
    material: &KeyMaterial,
    document: &[u8],
) -> Result<Option<ExternalRevocation>> {
    use pgp::{
        composed::{Deserializable, SignedPublicKey},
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
    let (cert, _) =
        SignedPublicKey::from_string(text).map_err(|_| Error::Refused(Outcome::Malformed))?;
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
    if fingerprint != primary {
        let sub = cert
            .public_subkeys
            .iter()
            .find(|s| s.key.fingerprint().as_bytes() == fingerprint)
            .ok_or_else(denied)?;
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
