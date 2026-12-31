//! Durable per-entry data keys and day-cohort destruction (PRD §7.10, §25 C1; spec 19 AT-C1-03).
//! Ciphertext and structural evidence are immutable. A committed cohort wrap precedes removal
//! of the independent unwrap key; cohort destruction follows removal of every independent key.
use crate::{
    Endpoint, Result, SdkError,
    endpoint::{Ctx, Inner},
};
use rtk_crypto::{AeadKey, AeadNonce, HpkeEnvelope, X25519Secret, hpke_open, hpke_seal};
use rtk_labels::ledger::{CohortId, DetailView, SinkDetail};
use rtk_proto::LedgerId;
use rtk_types::{HasOutcome, Outcome, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;
const DETAILS: &str = "disclosure-detail";
const WRAPS: &str = "disclosure-data-wrap";
const INFO: &[u8] = b"ratatoskr.ledger-detail-data-key/1";
#[derive(Clone, Serialize, Deserialize)]
struct DetailRecord {
    space: SpaceId,
    ledger: LedgerId,
    ciphertext: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
struct DataWrap {
    envelope: Option<HpkeEnvelope>,
    cohort: Option<CohortId>,
    independent_removed: bool,
}
fn key(space: SpaceId, ledger: LedgerId) -> Vec<u8> {
    [space.as_bytes().as_slice(), ledger.as_bytes()].concat()
}
fn entry_name(ledger: LedgerId) -> String {
    format!(
        "rtk-sdk.ledger-entry.{}",
        ledger
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}
fn cohort_name(cohort: CohortId) -> String {
    format!("rtk-sdk.ledger-cohort.{}", cohort.0)
}
fn aad(space: SpaceId, ledger: LedgerId) -> Vec<u8> {
    key(space, ledger)
}
fn data_key(bytes: &[u8]) -> Result<AeadKey> {
    Ok(AeadKey::from_bytes(Zeroizing::new(
        bytes
            .try_into()
            .map_err(|_| SdkError::from(Outcome::DecryptFailed))?,
    )))
}
pub(crate) fn seal(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    ledger: LedgerId,
    detail: &SinkDetail,
) -> Result<()> {
    if detail.identity.len() > 1024
        || detail.url.len() as u64 > ctx.operational()?.sink_url_max_length
        || detail
            .identity
            .chars()
            .chain(detail.url.chars())
            .any(char::is_control)
    {
        return Err(Outcome::Malformed.into());
    }
    let storage = key(space, ledger);
    if ctx.tx.exists(DETAILS, &storage)? {
        return Ok(());
    }
    let data = AeadKey::generate(ctx.rng);
    let unwrap = match ctx.inner.keystore.agreement_key(&entry_name(ledger))? {
        Some(k) => k,
        None => {
            let k = X25519Secret::generate(ctx.rng);
            ctx.inner
                .keystore
                .put_agreement_key(&entry_name(ledger), &k)?;
            k
        }
    };
    let encrypted = data.seal(
        &AeadNonce::ZERO,
        &aad(space, ledger),
        &Zeroizing::new(rtk_codec::to_vec(detail)?),
    )?;
    let wrap = DataWrap {
        envelope: Some(hpke_seal(
            &unwrap.public_key(),
            INFO,
            &aad(space, ledger),
            data.expose_secret(),
        )?),
        cohort: None,
        independent_removed: false,
    };
    ctx.tx.put(
        DETAILS,
        &storage,
        &DetailRecord {
            space,
            ledger,
            ciphertext: encrypted,
        },
    )?;
    ctx.tx.put(WRAPS, &storage, &wrap)
}
fn unwrap(inner: &Inner, record: &DetailRecord, wrap: &DataWrap) -> Result<Option<AeadKey>> {
    let Some(envelope) = &wrap.envelope else {
        return Ok(None);
    };
    let name = wrap
        .cohort
        .map(cohort_name)
        .unwrap_or_else(|| entry_name(record.ledger));
    let Some(k) = inner.keystore.agreement_key(&name)? else {
        return Ok(None);
    };
    Ok(Some(data_key(&hpke_open(
        &k,
        INFO,
        &aad(record.space, record.ledger),
        envelope,
    )?)?))
}
/// Two database transactions with explicit durability barriers; no key deletion occurs inside
/// the transaction which first persists its replacement wrap. Called on the compute pool.
pub(crate) fn maintain(inner: &Inner, now: Timestamp, rng: &mut dyn rtk_crypto::Rng) -> Result<()> {
    let mut cleanup = Vec::new();
    let mut destroy = BTreeSet::new();
    inner.db.txn(|tx| {
        let settings = crate::operational::load(tx)?;
        let records = tx.scan::<DetailRecord>(DETAILS, &[])?;
        let mut books = BTreeMap::new();
        for (storage, record) in records {
            let Some(mut wrap) = tx.get::<DataWrap>(WRAPS, &storage)? else {
                continue;
            };
            if let Some(c) = wrap.cohort {
                if !wrap.independent_removed {
                    cleanup.push((storage.clone(), record.ledger));
                }
                if now >= c.destroy_at().map_err(|e| SdkError::from(e.outcome()))? {
                    destroy.insert(c);
                }
                continue;
            }
            let ledger = match books.entry(record.space) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(crate::label_state::ledger(tx, record.space)?.0)
                }
            };
            let Some(entry) = ledger.entry(record.ledger) else {
                continue;
            };
            let plan = rtk_labels::ledger::plan_retention(
                &[entry.retention(now, None)],
                &BTreeSet::new(),
                settings.ledger_detail_retention,
                now,
            )
            .map_err(|e| SdkError::from(e.outcome()))?;
            for rewrap in plan.rewrap {
                let Some(data) = unwrap(inner, &record, &wrap)? else {
                    // Restoring an older database cannot resurrect a retired independent key.
                    // Keep structural evidence readable even if its obsolete wrap is all a
                    // backup retained. There is no data key to rewrap or recreate.
                    wrap.envelope = None;
                    wrap.cohort = Some(rewrap.cohort);
                    wrap.independent_removed = true;
                    tx.put(WRAPS, &storage, &wrap)?;
                    continue;
                };
                let name = cohort_name(rewrap.cohort);
                // A destroyed cohort is never recreated, including after a late finalization.
                if tx.exists("ledger-destroyed-cohort", &rewrap.cohort.0.to_be_bytes())? {
                    cleanup.push((storage.clone(), record.ledger));
                    wrap.cohort = Some(rewrap.cohort);
                    tx.put(WRAPS, &storage, &wrap)?;
                    continue;
                }
                let cohort = match inner.keystore.agreement_key(&name)? {
                    Some(k) => k,
                    None => {
                        let k = X25519Secret::generate(rng);
                        inner.keystore.put_agreement_key(&name, &k)?;
                        k
                    }
                };
                wrap.envelope = Some(hpke_seal(
                    &cohort.public_key(),
                    INFO,
                    &aad(record.space, record.ledger),
                    data.expose_secret(),
                )?);
                wrap.cohort = Some(rewrap.cohort);
                tx.put(WRAPS, &storage, &wrap)?;
                cleanup.push((storage.clone(), record.ledger));
            }
            destroy.extend(plan.destroy);
        }
        Ok(())
    })?;
    if !cleanup.is_empty() {
        rtk_env::failpoint!("ledger.retention.after_rewrap")?;
    }
    for (_, ledger) in &cleanup {
        inner.keystore.remove(&entry_name(*ledger))?;
    }
    inner.db.txn(|tx| {
        for (storage, _) in &cleanup {
            if let Some(mut wrap) = tx.get::<DataWrap>(WRAPS, storage)? {
                wrap.independent_removed = true;
                tx.put(WRAPS, storage, &wrap)?;
            }
        }
        let pending: BTreeSet<_> = tx
            .scan::<DataWrap>(WRAPS, &[])?
            .into_iter()
            .filter_map(|(_, w)| {
                if !w.independent_removed {
                    w.cohort
                } else {
                    None
                }
            })
            .collect();
        for cohort in &destroy {
            if pending.contains(cohort) {
                return Err(Outcome::JournalUnavailable.into());
            }
            tx.put("ledger-destroyed-cohort", &cohort.0.to_be_bytes(), cohort)?;
        }
        Ok(())
    })?;
    if !destroy.is_empty() {
        rtk_env::failpoint!("ledger.retention.before_destroy")?;
    }
    // Replay a committed destruction marker after a crash, even if no entry remains live.
    let cohorts = inner.db.txn(|tx| {
        Ok(tx
            .scan::<CohortId>("ledger-destroyed-cohort", &[])?
            .into_iter()
            .map(|(_, c)| c)
            .collect::<Vec<_>>())
    })?;
    for cohort in cohorts {
        inner.keystore.remove(&cohort_name(cohort))?;
    }
    Ok(())
}
/// A header routed without its body is insufficient (§6.3, §7.10). A local
/// burn preserves the certificate authenticated at opening. A header-only
/// tombstone never had that certificate.
fn visible_object(held: &crate::receive::MessageRecord) -> bool {
    held.has_content()
        || (matches!(
            held.status,
            crate::receive::MessageStatus::Burned | crate::receive::MessageStatus::Commit
        ) && held.sender_certificate.is_some()
            && held.refused_at.is_none())
}

/// A range is in space sequence order. Missing positions might belong to
/// the thread, so require coverage of the interval and a matching object.
pub(crate) fn access(
    ctx: &Ctx<'_>,
    intent: &rtk_proto::DisclosureIntent,
) -> Result<rtk_labels::ledger::DisclosureAccess> {
    use rtk_proto::DisclosedObject;
    let space = intent.space;
    let record = crate::space::load(ctx.tx, space)?;
    let principal = ctx.principal()?;
    let member = record.policy.holds_at(principal, "read", ctx.now);
    let inspect_disclosure = record
        .policy
        .holds_at(principal, "inspect:disclosure", ctx.now);
    let object_visible = member
        && !inspect_disclosure
        && match &intent.object {
            DisclosedObject::Message(message) => {
                crate::space::find(ctx.tx, message.space)?
                    .is_some_and(|source| source.policy.holds_at(principal, "read", ctx.now))
                    && crate::receive::message(ctx.tx, message.space, message.seq)?
                        .is_some_and(|held| held.reference() == *message && visible_object(&held))
            }
            DisclosedObject::ThreadRange { thread, from, to } => {
                let mut matched = false;
                for position in from.0..=to.0 {
                    let Some(held) =
                        crate::receive::message(ctx.tx, space, rtk_types::Seq(position))?
                    else {
                        return Ok(Default::default());
                    };
                    if held.header.statement.thread == *thread {
                        if !visible_object(&held) {
                            return Ok(Default::default());
                        }
                        matched = true;
                    }
                }
                matched
            }
            DisclosedObject::Space => true,
        };
    Ok(rtk_labels::ledger::DisclosureAccess {
        member,
        object_visible,
        inspect_disclosure,
    })
}

impl Endpoint {
    /// Run the idempotent C1 maintenance pass. The daemon calls this at UTC day boundaries
    /// even when no API request arrives. An admitted compute-pool pass runs to completion.
    pub async fn maintain_disclosure_details(&self) -> Result<()> {
        let inner = self.inner.clone();
        let result = async {
            self.pool
                .submit(move || inner.maintain_disclosure_details())?
                .await?
        }
        .await;
        self.inner
            .retirement_overdue
            .store(result.is_err(), std::sync::atomic::Ordering::Release);
        result
    }
    /// PRD §7.10/C1: a failed retirement pass remains visible until a complete retry succeeds.
    pub fn disclosure_retirement_overdue(&self) -> bool {
        self.inner
            .retirement_overdue
            .load(std::sync::atomic::Ordering::Acquire)
    }
    pub async fn disclosure_detail(&self, space: SpaceId, ledger: LedgerId) -> Result<DetailView> {
        self.maintain_disclosure_details().await?;
        self.run(move |ctx| detail(ctx, space, ledger)).await
    }
    pub async fn retain_disclosure_detail(
        &self,
        space: SpaceId,
        ledger: LedgerId,
        detail: SinkDetail,
    ) -> Result<()> {
        self.run(move |ctx| {
            let (book, _) = crate::label_state::ledger(ctx.tx, space)?;
            let entry = book
                .entry(ledger)
                .ok_or(SdkError::from(Outcome::NotFound))?;
            if entry.intent().actor != ctx.inner.device {
                return Err(Outcome::PolicyDenied.into());
            }
            let retention = entry.retention(ctx.now, None);
            let detail = match rtk_labels::ledger::detail_view(
                detail,
                retention.final_at,
                retention.exposure_end,
                ctx.now,
                ctx.operational()?.ledger_detail_retention,
            )
            .map_err(|e| SdkError::from(e.outcome()))?
            {
                DetailView::Full(detail) => detail,
                DetailView::Reduced => return Err(Outcome::PolicyDenied.into()),
            };
            seal(ctx, space, ledger, &detail)
        })
        .await
    }
}

pub(crate) fn detail(ctx: &Ctx<'_>, space: SpaceId, ledger: LedgerId) -> Result<DetailView> {
    let (book, _) = crate::label_state::ledger(ctx.tx, space)?;
    let entry = book
        .entry(ledger)
        .ok_or(SdkError::from(Outcome::NotFound))?;
    book.visible_entry(ledger, access(ctx, entry.intent())?)
        .map_err(|e| SdkError::from(e.outcome()))?;
    let storage = key(space, ledger);
    let Some(record) = ctx.tx.get::<DetailRecord>(DETAILS, &storage)? else {
        use rtk_labels::ledger::ExportedObjectId;
        let identity = match entry.exported_object() {
            Some(ExportedObjectId::Registration(id)) => {
                crate::registrations::recipient(ctx, space, id)?
            }
            Some(ExportedObjectId::Link(id)) => format!("link {id}"),
            None => return Ok(DetailView::Reduced),
        };
        let retention = entry.retention(ctx.now, None);
        return rtk_labels::ledger::detail_view(
            SinkDetail {
                identity,
                url: String::new(),
            },
            retention.final_at,
            retention.exposure_end,
            ctx.now,
            ctx.operational()?.ledger_detail_retention,
        )
        .map_err(|e| SdkError::from(e.outcome()));
    };
    let wrap: DataWrap = ctx
        .tx
        .get(WRAPS, &storage)?
        .ok_or(SdkError::from(Outcome::DecryptFailed))?;
    let Some(data) = unwrap(ctx.inner, &record, &wrap)? else {
        let retention = entry.retention(ctx.now, wrap.cohort);
        let duration = ctx.operational()?.ledger_detail_retention;
        let expired = retention
            .final_at
            .zip(retention.exposure_end)
            .and_then(|(a, b)| a.max(b).checked_add(duration))
            .is_some_and(|end| ctx.now >= end);
        return if expired
            || wrap
                .cohort
                .is_some_and(|c| c.destroy_at().is_ok_and(|end| ctx.now >= end))
        {
            Ok(DetailView::Reduced)
        } else {
            Err(Outcome::DecryptFailed.into())
        };
    };
    let bytes = data.open(&AeadNonce::ZERO, &aad(space, ledger), &record.ciphertext)?;
    let detail: SinkDetail = rtk_codec::from_slice(&bytes)?;
    let retention = entry.retention(ctx.now, wrap.cohort);
    rtk_labels::ledger::detail_view(
        detail,
        retention.final_at,
        retention.exposure_end,
        ctx.now,
        ctx.operational()?.ledger_detail_retention,
    )
    .map_err(|e| SdkError::from(e.outcome()))
}
