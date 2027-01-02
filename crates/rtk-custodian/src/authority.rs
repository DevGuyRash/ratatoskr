//! AF5, amplification detection (PRD §7.11 "ORP detection and bounds", the AF1–AF5 list, the
//! misclassification table and closure semantics; §3.9 `orp-monitor-cadence`; spec 06 §3.17,
//! AT-71).
//!
//! A credential's issuer-side authority is watched at every destination its policy names for an
//! adapter that declares that authority enumerable: one target per adapter and pinned origin.
//! The diff is against what the gate created, from the gate's own records only:
//! - the inventory the custodian listed, with the credential, when it accepted the credential and
//!   before any use of it was possible (authority that existed before the gate could exercise the
//!   credential cannot have been amplified through it);
//! - authority the gate's issuance protocols emitted, held in the issuance book.
//!
//! A target whose inventory could not be listed at acceptance has no such record, and every item
//! its issuer lists that the book does not hold is reported. Authority the issuer lists that the
//! gate did not create joins the permanent issuance quarantine book (closure semantics 4): its
//! closure stays open, and the handle shows "authority possibly live", until each item is
//! confirmed revoked. An item the issuer stops listing is not evidence of its death. Each
//! detection is also recorded in the signed use ledger.
//!
//! Every target is listed at least every `orp-monitor-cadence`. Listings run concurrently, each
//! within its own deadline, so one slow or failing issuer delays no other target; the custodian
//! admits no more targets than it can list within the cadence when every listing takes its whole
//! deadline. Listing is custodian-initiated cleanup: it releases nothing to any cell, is never
//! charged, and is never blocked by an exhausted ledger. Detection, not prevention.
use crate::adapter::AuthorityListing;
use crate::custodian::Custodian;
use crate::error::{Error, Result};
use crate::state::{AuthorityWatch, HandleRecord, LedgerEvent, UseLedgerEntry};
use crate::value::SecretValue;
use rtk_env::log::{Step, note};
use rtk_secrets::issuance::{AuthorityMonitor, Intent};
use rtk_secrets::policy::{Destination, UseForm, UsePolicy};
use rtk_secrets::{AuthorityHandleId, IssuanceId};
use rtk_types::{DurationMs, Outcome, SecretHandleId, Timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

/// The most identifiers one listing may hold.
const MAX_LISTED: usize = 4096;
/// The longest identifier kept.
const MAX_ID_BYTES: usize = 512;
/// How long one listing may take; past it, the listing failed for this pass.
const LISTING_DEADLINE: Duration = Duration::from_secs(10);
/// How many listings run at once.
const CONCURRENT_LISTINGS: usize = 32;
/// How often the monitor wakes to list what is due.
const TICK: Duration = Duration::from_secs(20);
/// The most targets this custodian watches.
pub(crate) const MAX_TARGETS: usize = 128;
/// The longest pass: every listing takes its whole deadline, `CONCURRENT_LISTINGS` at a time,
/// so a pass over `MAX_TARGETS` takes `MAX_TARGETS / CONCURRENT_LISTINGS` deadlines (40 s).
const PASS: u64 = (MAX_TARGETS / CONCURRENT_LISTINGS) as u64 * LISTING_DEADLINE.as_secs();
/// How long before its cadence runs out a target is listed again. A pass lists what is due when
/// it starts, so a target that falls due just after waits out the rest of that pass and the
/// wake-up interval, then the whole next pass behind every other target in it: two of the
/// longest passes and a tick, plus one listing deadline for each pass's own reading and
/// scheduling. Even then it is listed within the cadence.
const MARGIN: DurationMs =
    DurationMs::from_secs(TICK.as_secs() + 2 * PASS + LISTING_DEADLINE.as_secs());

/// Refuses a cadence that the monitor cannot keep.
pub(crate) fn check_cadence(cadence: DurationMs) -> Result<()> {
    if cadence <= MARGIN {
        return Err(Error::new(
            Outcome::BoundViolated {
                parameter: rtk_types::Param::OrpMonitorCadence,
            },
            "the authority monitor cannot list every target this often",
        ));
    }
    Ok(())
}

/// One watched destination of a credential: an adapter that lists its issuer's authority, at a
/// pinned origin the credential's policy names.
#[derive(Clone)]
pub(crate) struct Target {
    adapter: String,
    origin: String,
    destination: Destination,
    listing: AuthorityListing,
}

impl Target {
    pub(crate) fn key(&self) -> (String, String) {
        (self.adapter.clone(), self.origin.clone())
    }
}

impl Custodian {
    /// Every destination of `policy` where an installed adapter lists enumerable issuer
    /// authority, once per adapter and origin.
    pub(crate) fn authority_targets(&self, policy: &UsePolicy) -> Vec<Target> {
        let mut targets: BTreeMap<(String, String), Target> = BTreeMap::new();
        for clause in &policy.uses {
            let UseForm::Bound { adapter, .. } = &clause.form else {
                continue;
            };
            let Destination::Origin { origin, .. } = &clause.destination else {
                continue;
            };
            let Some(listing) = self
                .inner
                .adapters
                .get(adapter)
                .and_then(|bound| bound.manifest().authority)
            else {
                continue;
            };
            targets
                .entry((adapter.clone(), origin.clone()))
                .or_insert_with(|| Target {
                    adapter: adapter.clone(),
                    origin: origin.clone(),
                    destination: clause.destination.clone(),
                    listing,
                });
        }
        targets.into_values().collect()
    }

    /// The inventory each of `targets` lists now, with `value`, before the gate can use it: the
    /// watch of an accepted credential. A target that could not be listed has no inventory, and
    /// later listings report everything the gate did not create there.
    pub(crate) async fn accepted_inventory(
        &self,
        handle: SecretHandleId,
        targets: Vec<Target>,
        value: Arc<SecretValue>,
    ) -> BTreeMap<(String, String), Option<BTreeSet<AuthorityHandleId>>> {
        let mut listings = tokio::task::JoinSet::new();
        for target in targets {
            let (custodian, value) = (self.clone(), value.clone());
            listings.spawn(async move {
                let listed = match tokio::time::timeout(
                    LISTING_DEADLINE,
                    custodian.list(handle, &target, &value),
                )
                .await
                {
                    Ok(Ok(listed)) => Some(listed),
                    Ok(Err(error)) => {
                        note!(Warn, Step::Custodian, "AF5: an accepted credential's issuer authority could not be listed; later listings report all that the gate did not create", handle, outcome = error.outcome);
                        None
                    }
                    Err(_) => {
                        note!(Warn, Step::Custodian, "AF5: an accepted credential's issuer authority listing timed out; later listings report all that the gate did not create", handle, limit = LISTING_DEADLINE);
                        None
                    }
                };
                (target.key(), listed)
            });
        }
        let mut inventory = BTreeMap::new();
        while let Some(joined) = listings.join_next().await {
            if let Ok((key, listed)) = joined {
                inventory.insert(key, listed);
            }
        }
        inventory
    }

    /// The watch of an accepted credential: the held watch's targets, and the inventory of every
    /// target not watched yet. A newer generation never replaces a held target's record, so
    /// authority minted before it is still reported. Refused with `overloaded` when the custodian
    /// would watch more targets than it can list within the cadence.
    pub(crate) fn accepted_watch(
        held: Option<&AuthorityWatch>,
        others: usize,
        targets: &[Target],
        inventory: BTreeMap<(String, String), Option<BTreeSet<AuthorityHandleId>>>,
        cadence: DurationMs,
        now: Timestamp,
    ) -> Result<Option<AuthorityWatch>> {
        let mut watch = held.cloned().unwrap_or_default();
        let keys: BTreeSet<_> = targets.iter().map(Target::key).collect();
        watch.targets.retain(|key, _| keys.contains(key));
        for (key, listed) in inventory {
            if watch.targets.contains_key(&key) || !keys.contains(&key) {
                continue;
            }
            let mut monitor = AuthorityMonitor::new(cadence, now)?;
            for id in listed.into_iter().flatten() {
                monitor.gate_created(id);
            }
            watch.targets.insert(key, monitor);
        }
        if others + watch.targets.len() > MAX_TARGETS {
            return Err(Error::new(
                Outcome::Overloaded,
                "AF5 cannot list more issuer authority within its cadence",
            ));
        }
        Ok((!watch.targets.is_empty()).then_some(watch))
    }

    /// The AF5 owner (§7.11): every `TICK`, list every target that is due, so each one is listed
    /// at least every `orp-monitor-cadence`, until `stop`.
    /// Beside it, probe the replaced values whose creator asked for that (R-IND′): on its own, so
    /// that a slow destination delays no listing.
    pub async fn run_authority_monitor(&self, stop: impl Future<Output = ()>) {
        let stopped = tokio::sync::Notify::new();
        let listings = async {
            tokio::pin!(stop);
            loop {
                if let Err(error) = self.discard_closed_issuance().await {
                    note!(
                        Warn,
                        Step::Custodian,
                        "closed issuance cleanup deferred to the next pass",
                        tick = TICK,
                        outcome = error.outcome
                    );
                }
                if let Err(error) = self.monitor_authority().await {
                    note!(
                        Warn,
                        Step::Custodian,
                        "AF5 authority pass did not run; tried again at the next",
                        tick = TICK,
                        outcome = error.outcome
                    );
                }
                tokio::select! {
                    _ = &mut stop => break,
                    _ = tokio::time::sleep(TICK) => {}
                }
            }
            stopped.notify_one();
        };
        let probes = async {
            loop {
                if let Err(error) = self.probe_replaced_values().await {
                    note!(
                        Warn,
                        Step::Custodian,
                        "probes of replaced values deferred to the next pass",
                        tick = TICK,
                        outcome = error.outcome
                    );
                }
                tokio::select! {
                    _ = stopped.notified() => return,
                    _ = tokio::time::sleep(TICK) => {}
                }
            }
        };
        tokio::join!(listings, probes);
    }

    /// One AF5 pass: list every due target of every live credential, `CONCURRENT_LISTINGS` at a
    /// time and each within its own deadline. A target's failure is logged and leaves it due; the
    /// pass goes on.
    pub async fn monitor_authority(&self) -> Result<()> {
        let now = self.now();
        let due = self
            .read(|state, _| {
                let mut due = Vec::new();
                for (handle, record) in &state.handles {
                    if !monitored(record, now) {
                        continue;
                    }
                    let watch = state.authority.get(handle);
                    for target in self.authority_targets(&record.bundle.policy) {
                        let listed_lately = watch
                            .and_then(|watch| watch.targets.get(&target.key()))
                            .is_some_and(|monitor| !monitor.due(now.saturating_add(MARGIN)));
                        if !listed_lately {
                            due.push((*handle, target));
                        }
                    }
                }
                Ok(due)
            })
            .await?;
        let mut listings = tokio::task::JoinSet::new();
        let mut pending = due.into_iter();
        loop {
            while listings.len() < CONCURRENT_LISTINGS
                && let Some((handle, target)) = pending.next()
            {
                let custodian = self.clone();
                listings.spawn(async move {
                    let watched =
                        tokio::time::timeout(LISTING_DEADLINE, custodian.watch(handle, &target))
                            .await
                            .unwrap_or_else(|_| {
                                Err(Error::unknown("the issuer authority listing timed out"))
                            });
                    if let Err(error) = watched {
                        note!(
                            Warn,
                            Step::Custodian,
                            "AF5 issuer authority listing failed; it is retried while due",
                            handle,
                            limit = LISTING_DEADLINE,
                            outcome = error.outcome
                        );
                    }
                });
            }
            if listings.join_next().await.is_none() {
                return Ok(());
            }
        }
    }

    /// List one target's issuer authority with `handle`'s credential, by the adapter's declared
    /// route.
    async fn list(
        &self,
        handle: SecretHandleId,
        target: &Target,
        value: &SecretValue,
    ) -> Result<BTreeSet<AuthorityHandleId>> {
        let adapter = self
            .inner
            .adapters
            .get(&target.adapter)
            .ok_or_else(|| Error::denied("adapter not installed"))?;
        let plan = target.listing.request();
        // The listing goes only to the custodian: nothing of it reaches a cell.
        let received = crate::usepath::Received::new(crate::usepath::Check::Unchecked);
        let (status, body) = self
            .send_http(
                adapter.manifest(),
                &target.destination,
                &plan,
                value,
                &received,
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(crate::adapter::schema::fixed_error());
        }
        listed(&body, &target.listing)?
            .into_iter()
            .map(|id| authority_id(handle, &target.origin, &target.adapter, &id))
            .collect()
    }

    /// List one target of a held credential and quarantine what the gate did not create.
    async fn watch(&self, handle: SecretHandleId, target: &Target) -> Result<()> {
        let (envelope, policy) = self
            .read(|state, _| {
                let record = state
                    .handles
                    .get(&handle)
                    .ok_or_else(|| Error::denied("handle no longer held"))?;
                let now = self.now();
                self.check_feed(record, now)?;
                record.state.live(&record.bundle.policy, now, now)?;
                Ok((
                    record
                        .envelope
                        .clone()
                        .ok_or_else(|| Error::denied("secret burned here"))?,
                    record.bundle.policy.clone(),
                ))
            })
            .await?;
        let value = self.open_envelope(envelope, policy).await?;
        let listed = self.list(handle, target, &value).await?;
        drop(value);
        let keys = &self.inner.keys;
        let now = self.now();
        let key = target.key();
        let cadence = self.inner.bounds.orp_monitor_cadence();
        self.transact(|txn, _| {
            let Some(record) = txn.handle(&handle).cloned() else {
                return Ok(());
            };
            let mut watch = txn.authority_watch(&handle).cloned().unwrap_or_default();
            // A target with no record from acceptance (a policy accepted before AF5 watched it)
            // has no inventory: everything its issuer lists that the gate did not create is
            // reported.
            let monitor = match watch.targets.entry(key.clone()) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(AuthorityMonitor::new(cadence, now)?)
                }
            };
            let unexpected = monitor.diff(&listed, true, now)?;
            let book = &mut txn.issuance_mut().book;
            let instance = IssuanceId(
                rtk_proto::tagged_digest(
                    "ratatoskr.secret.af5-detection",
                    &(handle, &key.0, &key.1, now),
                )?[..16]
                    .try_into()
                    .map_err(|_| Error::failed("detection identifier"))?,
            );
            let quarantined = book.quarantine_detected(
                Intent {
                    instance,
                    issuer: target.origin.clone(),
                    idempotency_key: None,
                    lineage: record.lineage,
                },
                target
                    .listing
                    .types
                    .iter()
                    .map(|kind| (*kind).to_owned())
                    .collect(),
                &unexpected,
                record.bundle.policy.digest()?,
                now,
            )?;
            if !quarantined.is_empty() {
                txn.record(
                    keys,
                    UseLedgerEntry {
                        receipt: None,
                        readers: Default::default(),
                        scope: None,
                        seq: 0,
                        use_class: None,
                        handle,
                        event: LedgerEvent::AuthorityDetected {
                            count: quarantined.len() as u64,
                        },
                        use_name: String::new(),
                        destination: target.origin.clone(),
                        stamp: None,
                        at: now,
                        outcome: None,
                        reveal_equivalent: false,
                        echo_detected: false,
                        attempt: None,
                        on_behalf_of: None,
                    },
                )?;
                note!(
                    Warn,
                    Step::Custodian,
                    "AF5: the issuer lists authority the gate did not create; it is quarantined",
                    handle = record.bundle.policy.handle
                );
            }
            txn.put_authority_watch(handle, watch);
            Ok(())
        })
        .await
    }
}

/// Whether the monitor lists `record`'s targets at `now`: a live credential this custodian
/// holds. Only these count against `MAX_TARGETS`; a revoked, burned or expired credential is
/// never listed again, and its targets are free for another.
pub(crate) fn monitored(record: &HandleRecord, now: Timestamp) -> bool {
    !record.revoked
        && record.envelope.is_some()
        && record.state.live(&record.bundle.policy, now, now).is_ok()
}

/// The identifiers an authority listing answered, bounded in count and size. An answer that
/// does not match the declared shape is the adapter's one fixed typed error.
fn listed(body: &[u8], listing: &AuthorityListing) -> Result<Vec<String>> {
    let answer: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| crate::adapter::schema::fixed_error())?;
    let items = answer
        .get(listing.list)
        .and_then(serde_json::Value::as_array)
        .filter(|items| items.len() <= MAX_LISTED)
        .ok_or_else(crate::adapter::schema::fixed_error)?;
    items
        .iter()
        .map(|item| {
            let id = match item.get(listing.id) {
                Some(serde_json::Value::String(id)) => id.clone(),
                Some(serde_json::Value::Number(id)) => id.to_string(),
                _ => return Err(crate::adapter::schema::fixed_error()),
            };
            if id.is_empty() || id.len() > MAX_ID_BYTES {
                return Err(crate::adapter::schema::fixed_error());
            }
            Ok(id)
        })
        .collect()
}

/// The issuer-side authority item one credential's listing names, by the credential's handle,
/// the origin, the adapter and the issuer's identifier: each credential's watch quarantines what
/// it lists, so every handle that can reach an item shows it possibly live.
fn authority_id(
    handle: SecretHandleId,
    origin: &str,
    adapter: &str,
    id: &str,
) -> Result<AuthorityHandleId> {
    Ok(AuthorityHandleId(rtk_proto::tagged_digest(
        "ratatoskr.secret.issuer-authority",
        &(handle, origin, adapter, id),
    )?))
}
