//! AF5, amplification detection (PRD §7.11 "ORP detection and bounds", the AF1–AF5 list and
//! the misclassification table; §3.9 `orp-monitor-cadence`; spec 06 §3.17, AT-71).
//!
//! For every live credential whose adapter declares an issuer-side authority type enumerable,
//! the custodian lists that authority at the policy's pinned origin, with the credential, at
//! least every `orp-monitor-cadence`, and diffs it against what the gate created. Authority the
//! issuer lists when the watch is armed is the creator's own and known. Authority that appears
//! afterwards without the gate having created it is detected: recorded in the signed use ledger
//! and held possibly live on the handle until the issuer no longer lists it. Detection, not
//! prevention. Listing is custodian-initiated cleanup: it releases nothing to any cell, is never
//! charged, and is never blocked by an exhausted ledger. A failure for one credential is logged
//! and leaves every other credential's listing to run.
use crate::adapter::{AuthorityListing, HttpPlan};
use crate::custodian::Custodian;
use crate::error::{Error, Result};
use crate::state::{AuthorityWatch, LedgerEvent, UseLedgerEntry};
use rtk_secrets::AuthorityHandleId;
use rtk_secrets::issuance::AuthorityMonitor;
use rtk_secrets::policy::{Destination, UseForm};
use rtk_types::{SecretHandleId, defaults};
use std::collections::BTreeSet;
use std::future::Future;

/// The most identifiers one listing may hold.
const MAX_LISTED: usize = 4096;
/// The longest identifier kept.
const MAX_ID_BYTES: usize = 512;

/// One credential to list: its handle, adapter, origin and the clause that names them.
struct Target {
    handle: SecretHandleId,
    adapter: String,
    destination: Destination,
    origin: String,
    listing: AuthorityListing,
    due: bool,
}

impl Custodian {
    /// The AF5 owner (§7.11): one pass at once, then one at least twice per
    /// `orp-monitor-cadence`, so every watch is listed within its cadence, until `stop`.
    pub async fn run_authority_monitor(&self, stop: impl Future<Output = ()>) {
        tokio::pin!(stop);
        let tick = std::time::Duration::from_millis(defaults::ORP_MONITOR_CADENCE.as_millis() / 2);
        loop {
            if let Err(error) = self.monitor_authority().await {
                tracing::warn!(outcome = %error.outcome, "AF5 authority pass did not run");
            }
            tokio::select! {
                _ = &mut stop => return,
                _ = tokio::time::sleep(tick) => {}
            }
        }
    }

    /// One AF5 pass over every live credential whose adapter lists enumerable issuer authority
    /// and whose watch is due. Each credential's failure is logged; the pass goes on.
    pub async fn monitor_authority(&self) -> Result<()> {
        let now = self.now();
        let targets = self
            .read(|state, _| {
                let mut targets = Vec::new();
                for (handle, record) in &state.handles {
                    if record.revoked
                        || record.envelope.is_none()
                        || record.state.live(&record.bundle.policy, now, now).is_err()
                    {
                        continue;
                    }
                    let found = record.bundle.policy.uses.iter().find_map(|clause| {
                        let UseForm::Bound { adapter, .. } = &clause.form else {
                            return None;
                        };
                        let Destination::Origin { origin, .. } = &clause.destination else {
                            return None;
                        };
                        let listing = self.inner.adapters.get(adapter)?.manifest().authority?;
                        Some((
                            adapter.clone(),
                            clause.destination.clone(),
                            origin.clone(),
                            listing,
                        ))
                    });
                    let Some((adapter, destination, origin, listing)) = found else {
                        continue;
                    };
                    let due = state
                        .authority
                        .get(handle)
                        .is_none_or(|watch| watch.origin != origin || watch.monitor.due(now));
                    targets.push(Target {
                        handle: *handle,
                        adapter,
                        destination,
                        origin,
                        listing,
                        due,
                    });
                }
                Ok(targets)
            })
            .await?;
        for target in targets.into_iter().filter(|target| target.due) {
            if let Err(error) = self.watch_authority(&target).await {
                tracing::warn!(
                    handle = %target.handle,
                    outcome = %error.outcome,
                    "AF5 issuer authority listing failed; it is retried next pass"
                );
            }
        }
        Ok(())
    }

    /// List one credential's issuer authority and record what the gate did not create.
    async fn watch_authority(&self, target: &Target) -> Result<()> {
        let (envelope, policy) = self
            .read(|state, _| {
                let record = state
                    .handles
                    .get(&target.handle)
                    .ok_or_else(|| Error::denied("handle no longer held"))?;
                Ok((
                    record
                        .envelope
                        .clone()
                        .ok_or_else(|| Error::denied("secret burned here"))?,
                    record.bundle.policy.clone(),
                ))
            })
            .await?;
        let adapter = self
            .inner
            .adapters
            .get(&target.adapter)
            .ok_or_else(|| Error::denied("adapter not installed"))?;
        let value = self.open_envelope(envelope, policy).await?;
        let plan = HttpPlan {
            method: ::http::Method::GET,
            path: target.listing.path.to_owned(),
            headers: vec![(
                ::http::header::ACCEPT,
                ::http::HeaderValue::from_static("application/json"),
            )],
            body: Vec::new(),
            credential: true,
        };
        // The listing goes only to the custodian: nothing of it reaches a cell.
        let received = crate::usepath::Received::new(crate::usepath::Check::Unchecked);
        let (_, body) = self
            .send_http(
                adapter.manifest(),
                &target.destination,
                &plan,
                &value,
                &received,
            )
            .await?;
        drop(value);
        let listed = listed(&body, &target.listing)?
            .into_iter()
            .map(|id| authority_id(&target.origin, &target.adapter, &id))
            .collect::<Result<BTreeSet<_>>>()?;
        let keys = &self.inner.keys;
        let now = self.now();
        self.transact(|txn, _| {
            let Some(record) = txn.handle(&target.handle).cloned() else {
                return Ok(());
            };
            let watch = match txn.authority_watch(&target.handle) {
                Some(watch) if watch.origin == target.origin => watch.clone(),
                // Armed now, or re-armed for a new origin: what the issuer lists is known.
                _ => {
                    let mut monitor = AuthorityMonitor::new(defaults::ORP_MONITOR_CADENCE, now)?;
                    for id in &listed {
                        monitor.gate_created(*id);
                    }
                    AuthorityWatch {
                        origin: target.origin.clone(),
                        monitor,
                        detected: BTreeSet::new(),
                    }
                }
            };
            let mut watch = watch;
            let unexpected = watch.monitor.diff(&listed, true, now)?;
            let appeared = unexpected.difference(&watch.detected).count() as u64;
            // Held possibly live only while the issuer still lists it.
            watch.detected = unexpected;
            if appeared > 0 {
                txn.record(
                    keys,
                    UseLedgerEntry {
                        seq: 0,
                        use_class: None,
                        handle: target.handle,
                        event: LedgerEvent::AuthorityDetected { count: appeared },
                        use_name: String::new(),
                        destination: target.origin.clone(),
                        stamp: None,
                        at: now,
                        outcome: None,
                        reveal_equivalent: false,
                        echo_detected: false,
                        attempt: None,
                    },
                )?;
                tracing::warn!(
                    handle = %record.bundle.policy.handle,
                    appeared,
                    "AF5: the issuer lists authority the gate did not create"
                );
            }
            txn.put_authority_watch(target.handle, watch);
            Ok(())
        })
        .await
    }

    /// Whether AF5 holds authority of this handle's issuer possibly live.
    pub(crate) fn authority_detected(state: &crate::state::State, handle: SecretHandleId) -> bool {
        state
            .authority
            .get(&handle)
            .is_some_and(|watch| !watch.detected.is_empty())
    }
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

/// The issuer-side authority item, named by its origin, adapter and the issuer's identifier.
fn authority_id(origin: &str, adapter: &str, id: &str) -> Result<AuthorityHandleId> {
    Ok(AuthorityHandleId(rtk_proto::tagged_digest(
        "ratatoskr.secret.issuer-authority",
        &(origin, adapter, id),
    )?))
}
