//! What every broker task shares: the stores and journals, the keys, the limits, and the
//! broker-wide caches derived from the authority journal.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use rtk_env::Clock;
use rtk_identity::IdentityAuthorityKeyCertificate;
use rtk_policy::{BrokerConsentFilter, OperationRegistry};
use rtk_proto::{BrokerId, Scope};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{DeviceId, DurationMs, OrgId, PrincipalId, SpaceId, Timestamp, WakeLevel};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{Limits, RateLimits};
use crate::directory::Directory;
use crate::error::BrokerResult;
use crate::hub::Hub;
use crate::journal::{Journals, consent_filter_key};
use crate::keys::BrokerKeys;
use crate::lease::Leases;
use crate::limits::RateLimiter;
use crate::push::PushDispatcher;
use crate::wire::{Signer, TrustAnchor, decode};

/// The authenticated party behind a request: a session's device and principal.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Caller {
    /// The device.
    pub device: DeviceId,
    /// Its principal.
    pub principal: PrincipalId,
    /// The principal's org.
    pub org: OrgId,
    /// The device's key.
    pub key: rtk_crypto::VerifyingKey,
    /// Whether the principal is probationary (§13.3).
    pub probationary: bool,
    /// The device's certificate, as presented at session establishment.
    pub certificate: rtk_proto::Signed<rtk_proto::DeviceCertificate>,
    /// The principal's credential, as presented at session establishment.
    pub credential: rtk_proto::Signed<rtk_proto::PrincipalCredential>,
}

impl Caller {
    pub(crate) fn address(&self) -> crate::DeviceAddress {
        (self.principal, self.device)
    }
}

/// For each member, the journaled broker consent bytes and the filter parsed from them.
pub(crate) type Consents = HashMap<PrincipalId, (Vec<u8>, Arc<BrokerConsentFilter>)>;

/// Broker-wide state.
pub(crate) struct Shared<P, J> {
    /// The conversations whose members appointed this server. Empty for a home broker,
    /// which serves whatever its own stores hold.
    pub(crate) appointed: std::collections::BTreeSet<rtk_types::SpaceId>,
    pub(crate) archive: Vec<crate::succession::Archive>,
    /// At an appointed server: whom their home holds on probation, and when it said so (§13.3).
    /// Each session brings the word again, so it isn't stored.
    pub(crate) home_words: Mutex<HashMap<(OrgId, PrincipalId), (rtk_types::Timestamp, bool)>>,
    pub trace: std::sync::OnceLock<Arc<dyn rtk_env::TraceSink>>,
    pub(crate) enrollment: Option<Arc<dyn crate::DeviceCodeService>>,
    /// Requests of devices without an identity, for their org's authority to take (§4.2).
    pub(crate) enrollment_relay: crate::enrollment_relay::Relay,
    pub(crate) journals: Journals<P, J>,
    pub(crate) keys: Arc<BrokerKeys>,
    pub(crate) limits: Limits,
    pub(crate) bounds: rtk_types::SecurityBounds,
    pub(crate) rates: RateLimits,
    pub(crate) leases: Leases,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) hub: Hub,
    pub(crate) registry: OperationRegistry,
    pub(crate) directory: Directory,
    pub(crate) push: Arc<dyn PushDispatcher>,
    pub(crate) member_hooks: crate::member_hook::Service,
    pub(crate) push_queue: crate::push::PushQueue,
    pub(crate) push_registrations: crate::push::Registrations,
    pub(crate) limiter: RateLimiter,
    pub(crate) trust: Vec<TrustAnchor>,
    pub(crate) tracker: TaskTracker,
    pub(crate) cancel: CancellationToken,
    pub(crate) revoked: Mutex<HashSet<(PrincipalId, Option<DeviceId>)>>,
    pub(crate) consent: Mutex<Consents>,
    pub(crate) scope_locks: Mutex<BTreeMap<Scope, Arc<tokio::sync::Mutex<()>>>>,
    pub(crate) spaces: Mutex<HashMap<SpaceId, crate::space::SpaceHandle>>,
    pub(crate) retention_deadlines: Mutex<HashMap<SpaceId, Timestamp>>,
    pub(crate) retention_retry_delay: Mutex<HashMap<SpaceId, DurationMs>>,
    pub(crate) retention_changed: tokio::sync::Notify,
    pub(crate) kt: Arc<crate::kt::KtLog>,
    /// What this server followed of other servers' key changes.
    pub(crate) partner_keys: Arc<crate::partner_keys::PartnerKeys>,
    /// The origin of the organization's log, and its witnesses where this server has any.
    pub(crate) log_pins: (String, Option<rtk_kt::WitnessPolicy>),
    pub(crate) publisher: Option<Arc<crate::witnessing::Publisher>>,
    pub(crate) operator: crate::operator::Publication,
    pub(crate) state_directory: std::path::PathBuf,
    pub(crate) mirror_directory: std::path::PathBuf,
    pub(crate) audit: crate::audit::AuditStore,
    pub(crate) blobs: crate::blob::BlobStore,
    pub(crate) federation: Option<Arc<crate::federation::Federation>>,
    /// Replacements that are asked for readers of copies (§8.8).
    pub(crate) sources: crate::projection::Sources,
    pub(crate) pools: crate::pool::Pools,
    /// What the broker offers in capability negotiation (§23.4).
    pub(crate) offer: rtk_proto::CapabilityOffer,
    pub(crate) secret_revocations: Option<Arc<dyn crate::router::SecretRevocations>>,
    /// An operator-installed policy over message headers (§16.1).
    pub(crate) metadata: Option<crate::metadata::Policies>,
    /// Who moderates transparent spaces for the operator (§13.1).
    pub(crate) moderators: std::collections::BTreeSet<PrincipalId>,
}

/// What enrollment establishes about an existing roster entry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    Eligible,
    Inactive,
    Unknown,
}

impl<P, J> Shared<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    /// Whether this server was appointed to other conversations than this one.
    pub(crate) fn elsewhere(&self, space: rtk_types::SpaceId) -> bool {
        !self.appointed.is_empty()
            && !self.appointed.contains(&space)
            && self.archive_for(space).is_none()
    }

    /// Every key that sequenced the spaces of these stores, the present one first: this server's,
    /// and those of the servers it was appointed after (§18.4).
    pub(crate) fn sequencer_keys(&self) -> Vec<rtk_crypto::VerifyingKey> {
        let mut keys = self.keys.own_line();
        for term in self.audit.past.iter() {
            if !keys.contains(&term.key) {
                keys.push(term.key);
            }
        }
        keys
    }

    pub(crate) fn archive_for(
        &self,
        space: rtk_types::SpaceId,
    ) -> Option<crate::succession::Archive> {
        self.archive.iter().find(|a| a.space == space).copied()
    }

    pub(crate) fn check_running(&self) -> crate::BrokerResult<()> {
        if self.cancel.is_cancelled() {
            Err(crate::BrokerError::refused(
                rtk_types::Outcome::TargetUnavailable,
            ))
        } else {
            Ok(())
        }
    }

    pub(crate) fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// One §13.3 allowance across principal and space card creation.
    pub(crate) fn charge_card(&self, caller: &Caller, now: Timestamp) -> BrokerResult<()> {
        let rate = self.rates.card_creation;
        if self
            .limiter
            .allow_identity("card-creation", caller, rate, &self.rates, now)
        {
            Ok(())
        } else {
            Err(crate::BrokerError::Overloaded {
                retry_after: DurationMs::from_millis(rate.per_ms),
            })
        }
    }

    pub(crate) fn broker_id(&self) -> BrokerId {
        self.keys.broker_id()
    }

    pub(crate) fn signer(&self) -> Signer<'_> {
        self.keys.signer()
    }

    /// The serialization lock of a non-space scope (authority events of one scope are
    /// processed serially, INV-JNL-9).
    pub(crate) fn scope_lock(&self, scope: Scope) -> Arc<tokio::sync::Mutex<()>> {
        self.scope_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(scope)
            .or_default()
            .clone()
    }

    /// Whether `device` of `principal` (or the whole principal) is revoked; positive answers are
    /// cached, the journal-derived state is consulted otherwise.
    pub(crate) async fn is_revoked(
        &self,
        principal: PrincipalId,
        device: DeviceId,
    ) -> BrokerResult<bool> {
        self.revoked_in(principal, device, None).await
    }

    pub(crate) async fn caller_revoked(&self, caller: &Caller) -> BrokerResult<bool> {
        self.revoked_in(caller.principal, caller.device, Some(caller.org))
            .await
    }

    pub(crate) async fn revoked_in(
        &self,
        principal: PrincipalId,
        device: DeviceId,
        org: Option<OrgId>,
    ) -> BrokerResult<bool> {
        if self.inactive(principal, device, org).await? {
            return Ok(true);
        }
        if self.keys.cluster {
            // The other node can die between the durable revocation and its
            // application. Never authorize from an older primary projection.
            let scope = Scope::Principal(principal);
            let committed = self.journals.authority.head(scope).await?;
            let applied = self
                .journals
                .primary
                .applied_head(rtk_store::JournalKind::Authority, scope)
                .await?;
            if applied.position < committed.position
                || (applied.position == committed.position && applied.hash != committed.hash)
            {
                return Err(crate::BrokerError::refused(
                    rtk_types::Outcome::JournalUnavailable,
                ));
            }
        }
        self.journal_revoked(None, principal, device).await
    }

    /// Only a verified home outside this directory's remit explains a missing record.
    /// Check enrollment outside the store transaction, including for roster devices.
    pub(crate) async fn inactive(
        &self,
        principal: PrincipalId,
        device: DeviceId,
        org: Option<OrgId>,
    ) -> BrokerResult<bool> {
        Ok(self.standing(principal, device, org).await? != Standing::Eligible)
    }

    /// A missing directory record and an admission without a verified home prove
    /// neither eligibility for a new admission nor removal from an existing pool.
    pub(crate) async fn standing(
        &self,
        principal: PrincipalId,
        device: DeviceId,
        org: Option<OrgId>,
    ) -> BrokerResult<Standing> {
        if self.cached_revocation(principal, device) {
            return Ok(Standing::Inactive);
        }
        let Some(service) = &self.enrollment else {
            return Ok(Standing::Eligible);
        };
        Ok(match service.active(principal, device).await? {
            Some(false) => Standing::Inactive,
            Some(true) => Standing::Eligible,
            None => match org {
                None => Standing::Unknown,
                Some(org)
                    if self
                        .federation
                        .as_ref()
                        .is_some_and(|f| f.home_of(org).is_some()) =>
                {
                    Standing::Eligible
                }
                Some(_) => Standing::Inactive,
            },
        })
    }

    fn cached_revocation(&self, principal: PrincipalId, device: DeviceId) -> bool {
        let revoked = self.revoked.lock().unwrap_or_else(|e| e.into_inner());
        revoked.contains(&(principal, None)) || revoked.contains(&(principal, Some(device)))
    }

    pub(crate) async fn journal_revoked(
        &self,
        tx: Option<&mut P::Txn>,
        principal: PrincipalId,
        device: DeviceId,
    ) -> BrokerResult<bool> {
        if self.cached_revocation(principal, device) {
            return Ok(true);
        }
        let revoked = self.journals.is_revoked_at(tx, principal, device).await?;
        if revoked {
            self.revoked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((principal, Some(device)));
        }
        Ok(revoked)
    }

    pub(crate) async fn consent_ceiling(
        &self,
        filter: Arc<rtk_policy::BrokerConsentFilter>,
        now: Timestamp,
        action: rtk_proto::ConsentAction,
        mut world: rtk_policy::ConsentWorld,
    ) -> BrokerResult<Option<WakeLevel>> {
        if !filter.applies_at(now, action) {
            return Ok(Some(WakeLevel::Interrupt));
        }
        if let Some((maximum, window)) = filter.rate_limit() {
            let category = match action {
                rtk_proto::ConsentAction::Wake => "consent-wake",
                rtk_proto::ConsentAction::Contact => "consent-contact",
                _ => "consent-dispatch",
            };
            let Some(used) =
                self.limiter
                    .consent_usage(category, filter.principal, maximum, window, now)
            else {
                return Ok(None);
            };
            world.rate_usage = Some((window, used));
        }
        self.journals
            .compute()
            .submit(move || {
                for wake in [
                    WakeLevel::Interrupt,
                    WakeLevel::Urgent,
                    WakeLevel::Normal,
                    WakeLevel::None,
                ] {
                    if filter.permits(now, action, wake, &world, &[], now)? {
                        return Ok(Some(wake));
                    }
                    if action != rtk_proto::ConsentAction::Wake {
                        break;
                    }
                }
                Ok::<_, rtk_policy::PolicyError>(None)
            })?
            .await?
            .map_err(crate::BrokerError::from)
    }

    /// The principal's broker-enforced consent filter projection, if it published one. The
    /// journal is read each time, because another broker of the cluster may have taken the last
    /// change; only the checked form of what it holds is kept.
    pub(crate) async fn consent_filter(
        &self,
        principal: PrincipalId,
    ) -> BrokerResult<Option<Arc<BrokerConsentFilter>>> {
        self.consent_at(None, principal).await
    }

    pub(crate) async fn consent_at(
        &self,
        tx: Option<&mut P::Txn>,
        principal: PrincipalId,
    ) -> BrokerResult<Option<Arc<BrokerConsentFilter>>> {
        let Some(stored) = self
            .journals
            .authority_at(tx, Scope::Principal(principal), consent_filter_key())
            .await?
        else {
            return Ok(None);
        };
        if let Some((from, filter)) = self
            .consent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&principal)
            && *from == stored
        {
            return Ok(Some(filter.clone()));
        }
        let (_version, filter): (u64, Vec<u8>) = decode(&stored)?;
        let wire: rtk_proto::BrokerConsentFilter = decode(&filter)?;
        let audience = data_encoding::HEXLOWER.encode(self.broker_id().as_bytes());
        // Only this trusted journal-load path may use the stored holder: publication already
        // authenticated it against the principal and the live session.
        let imported = self
            .journals
            .compute()
            .submit(move || {
                BrokerConsentFilter::from_wire(&wire, principal, &audience, wire.holder)
            })?
            .await??;
        let filter = Arc::new(imported);
        self.consent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(principal, (stored, filter.clone()));
        Ok(Some(filter))
    }

    /// The highest wake the principal's quiet hours let through at `now` (§11.2). Read for every
    /// grant: another broker of the cluster may have taken the last choice.
    pub(crate) async fn quiet_hours_ceiling(
        &self,
        tx: &mut P::Txn,
        principal: PrincipalId,
        now: rtk_types::Timestamp,
    ) -> BrokerResult<rtk_types::WakeLevel> {
        let choice = self.journals.quiet_hours_at(Some(tx), principal).await?;
        let hours = choice.and_then(|(_, hours)| hours);
        Ok(rtk_wake::quiet_hours_ceiling(hours.as_ref(), now))
    }

    /// The trust anchor of `org`, if pinned.
    pub(crate) fn anchor(&self, org: OrgId) -> Option<&TrustAnchor> {
        self.trust.iter().find(|anchor| anchor.org == org)
    }

    /// Take a presented certificate that renews one in force: the same key, certified by the root
    /// in force for longer. Any other changes nothing, so a key the operator did not pin, or took
    /// out of the pinned trust, never comes in this way, and neither does anything while the root
    /// is declared compromised.
    pub(crate) async fn renew_authority(
        &self,
        presented: IdentityAuthorityKeyCertificate,
    ) -> BrokerResult<()> {
        let Ok(trust) = crate::org_root::trust(self, presented.org).await else {
            return Ok(());
        };
        if trust
            .authorities()
            .iter()
            .all(|held| held.key != presented.key)
        {
            // Whoever replaced the root and its authority key pins them at each server by hand, and
            // a server that was left out refuses every member who has them.
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Authentication,
                "a device was certified with an authority key this server does not know: if the organization replaced its root, install the new one here with `rtkd org-root install --anchor <file>` and restart",
                org = presented.org
            );
            return Ok(());
        }
        let now = self.now();
        let checked = presented.clone();
        let renews = crate::space::run_compute(self, move || {
            let Ok((root, authorities)) = trust.current() else {
                return Ok(false);
            };
            Ok(!authorities.contains(&checked)
                && authorities
                    .iter()
                    .filter(|held| held.key == checked.key)
                    .all(|held| checked.renews(held))
                && checked.verify(root, now).is_ok())
        })
        .await?;
        if renews {
            crate::org_root::record_renewal(self, presented).await?;
            if let Some(federation) = &self.federation {
                federation.judge_unproven();
            }
        }
        Ok(())
    }

    /// Org-level probation and independently certified enrollment-link probation both apply.
    pub(crate) async fn probationary(
        &self,
        org: OrgId,
        principal: PrincipalId,
    ) -> BrokerResult<bool> {
        self.probationary_at(None, org, principal).await
    }
    pub(crate) async fn probationary_at(
        &self,
        tx: Option<&mut P::Txn>,
        org: OrgId,
        principal: PrincipalId,
    ) -> BrokerResult<bool> {
        if self.anchor(org).is_some_and(|anchor| anchor.probationary) {
            return Ok(true);
        }
        let status = self
            .journals
            .authority_at(
                tx,
                Scope::Principal(principal),
                crate::authority::principal_status_key(org),
            )
            .await?;
        let status = status
            .map(|bytes| decode::<rtk_proto::Signed<crate::wire::PrincipalStatus>>(&bytes))
            .transpose()?
            .map(|status| status.statement);
        // Here the organization's authority reports to this server, or a partner's home speaks for
        // its people.
        let told = self.appointed.is_empty()
            || self
                .federation
                .as_ref()
                .is_some_and(|federation| federation.home_of(org).is_some());
        if told {
            return Ok(status.is_some_and(|status| status.probationary));
        }
        // A server appointed to a conversation is told nothing by itself. Until the home of its
        // people says otherwise, it holds them to the strict limits.
        if status.as_ref().is_some_and(|status| !status.probationary) {
            return Ok(false);
        }
        let words = self
            .home_words
            .lock()
            .unwrap_or_else(|held| held.into_inner());
        Ok(words
            .get(&(org, principal))
            .filter(|(at, _)| status.is_none_or(|status| status.issued_at <= *at))
            .is_none_or(|(_, probationary)| *probationary))
    }
}

/// The authority journal as the hosted services see it ([`crate::router::Authority`]).
struct Hosted<P, J>(std::sync::Arc<Shared<P, J>>);

impl<P, J> crate::router::AuthorityOps for Hosted<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    fn commit(
        &self,
        space: SpaceId,
        event: rtk_proto::AuthorityEvent,
    ) -> crate::router::Pending<'_, BrokerResult<crate::wire::AuthorityAck>> {
        Box::pin(async move {
            let (reply, response) = tokio::sync::oneshot::channel();
            let retry = rtk_types::DurationMs::from_millis(self.0.limits.retry_after_ms);
            crate::space::handle(&self.0, space)
                .submit(crate::space::Command::Authority { event, reply }, retry)?;
            response.await.map_err(|_| {
                crate::error::BrokerError::refused(rtk_types::Outcome::TargetUnavailable)
            })?
        })
    }

    fn state(
        &self,
        scope: Scope,
        key: rtk_proto::DedupKey,
    ) -> crate::router::Pending<'_, BrokerResult<Option<Vec<u8>>>> {
        Box::pin(async move { self.0.journals.authority_state(scope, key).await })
    }

    fn committed(
        &self,
        scope: Scope,
        after: u64,
        max: usize,
    ) -> crate::router::Pending<'_, BrokerResult<Vec<crate::router::CommittedAuthority>>> {
        Box::pin(async move {
            self.0.journals.require_not_fail_closed()?;
            self.0.journals.settle(scope).await?;
            let head = self
                .0
                .journals
                .primary
                .applied_head(rtk_store::JournalKind::Authority, scope)
                .await?;
            if after >= head.position {
                return Ok(Vec::new());
            }
            let entries = self
                .0
                .journals
                .authority
                .read_from(scope, after + 1, max)
                .await?;
            entries
                .into_iter()
                .take_while(|entry| entry.position() <= head.position)
                .map(|entry| {
                    let change = if let Ok(record) =
                        decode::<crate::wire::PrincipalStatusSubmit>(entry.body())
                    {
                        crate::router::AuthorityChange::PrincipalStatus(record.status)
                    } else if let Ok(record) = decode::<crate::org_root::Renewal>(entry.body()) {
                        crate::router::AuthorityChange::Renewal(record.renewal)
                    } else {
                        crate::router::AuthorityChange::Core(Box::new(
                            crate::journal::authority_record(entry.body())?.0,
                        ))
                    };
                    Ok(crate::router::CommittedAuthority {
                        head: entry.head(),
                        change,
                    })
                })
                .collect()
        })
    }
}

/// The authority seam handed to a hosted service with each request.
pub(crate) fn authority<P, J>(shared: &std::sync::Arc<Shared<P, J>>) -> crate::router::Authority
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    crate::router::Authority(std::sync::Arc::new(Hosted(shared.clone())))
}
