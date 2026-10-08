//! Bundles (§5.1): signed frames as files for offline transport, with the exporter's freshness
//! stamp. A bundle is transport, not authority: every item is validated exactly as a network
//! delivery is. An importer holding a higher mark than the stamp takes the content as history
//! only (`bundle-stale`); one with no marks shows it `offline-stale` until its feeds sync. Each
//! item is recorded in a durable progress table in the same transaction that applies it, so a
//! crash resumes without re-applying and a repeated import changes nothing.

use rtk_proto::{
    Bundle, BundleItem, Deliver, FeedHead, FreshnessStamp, HighWaterMarks, KtTreeHead,
    MAX_BUNDLE_ITEMS, MAX_BUNDLE_LEN, UnverifiedBundle, split_export,
};
use rtk_types::{Generation, HasOutcome, Outcome, Seq, SpaceId};
use serde::{Deserialize, Serialize};

use crate::dispatch::{self, InboxState};
use crate::endpoint::{Ctx, Endpoint};
use crate::error::{Result, SdkError};
use crate::facts;
use crate::outbox::{self, EntryState};
use crate::receive::{self, MessageStatus};
use crate::space;
use crate::store::kind;

/// The result of importing one bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleImport {
    /// The bundle's identity (the digest of its signed manifest).
    pub bundle: [u8; 32],
    /// `bundle-stale` (content is history only) or `offline-stale` (shown so until the
    /// missing feeds sync); none when the bundle is current.
    pub freshness: Option<Outcome>,
    /// What happened to each item, in order.
    pub items: Vec<ImportedItem>,
}

/// One item's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedItem {
    /// Its index in the bundle.
    pub index: usize,
    /// None when applied now; `Some` with the typed reason otherwise. An item a previous
    /// import already applied is reported as applied and changes nothing.
    pub outcome: Option<Outcome>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Progress {
    outcome: Option<ProgressOutcome>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
enum ProgressOutcome {
    Skipped,
    Refused,
}

fn progress_key(bundle: &[u8; 32], index: usize) -> Vec<u8> {
    let mut key = bundle.to_vec();
    key.extend_from_slice(&(index as u64).to_be_bytes());
    key
}

fn zero_head() -> FeedHead {
    FeedHead {
        position: 0,
        hash: [0; 32],
    }
}

fn high_water(ctx: &Ctx<'_>, space: SpaceId) -> Result<HighWaterMarks> {
    let marks = facts::marks(ctx.tx)?;
    let record = space::find(ctx.tx, space)?;
    Ok(HighWaterMarks {
        sequencer_generation: marks.sequencer_generation,
        policy_generation: record.map(|r| r.policy.generation),
        burn_feed_head: marks.burn.map(|(head, _)| head),
        revocation_feed_head: marks.revocation.map(|(head, _)| head),
        kt_head: marks.kt,
    })
}

fn export(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    after: Seq,
    max_len: usize,
    max_items: usize,
) -> Result<Vec<Vec<u8>>> {
    let record = space::load(ctx.tx, space)?;
    let marks = facts::marks(ctx.tx)?;
    let stamp = FreshnessStamp {
        sequencer_generation: marks.sequencer_generation.unwrap_or(Generation(0)),
        policy_generation: record.policy.generation,
        burn_feed_head: marks.burn.map_or_else(zero_head, |(head, _)| head),
        revocation_feed_head: marks.revocation.map_or_else(zero_head, |(head, _)| head),
        kt_head: marks.kt.unwrap_or(KtTreeHead {
            tree_size: 0,
            root_hash: [0; 32],
        }),
        exported_at: ctx.now,
    };
    let mut items = Vec::new();
    let held: Vec<(Vec<u8>, receive::MessageRecord)> =
        ctx.tx.scan(kind::MESSAGE, space.as_bytes())?;
    for (_, message) in held {
        if message.annotation.statement.seq <= after
            || matches!(
                message.status,
                MessageStatus::Burned | MessageStatus::Denied(_)
            )
            || message.mls.is_empty()
        {
            continue;
        }
        items.push(BundleItem::Sequenced(Deliver {
            annotation: message.annotation,
            header: message.header,
            mls: message.mls,
        }));
    }
    // Sends written while offline travel as outbound items addressed to the sequencer.
    outbox::prepare_space(ctx, space)?;
    for entry in outbox::entries(ctx.tx, space)? {
        if let EntryState::Prepared {
            header,
            mls,
            generation,
        } = entry.state
        {
            items.push(BundleItem::Outbound(rtk_proto::SendMessage {
                header,
                mls,
                device_generation: generation,
            }));
        }
    }
    let groups = split_export(
        items,
        max_len.min(MAX_BUNDLE_LEN),
        max_items.min(MAX_BUNDLE_ITEMS),
    )?;
    let count =
        u32::try_from(groups.len().max(1)).map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
    let mut bundles = Vec::new();
    if groups.is_empty() {
        bundles.push(
            Bundle::seal(
                ctx.inner.keys.signing(),
                ctx.inner.device,
                space,
                stamp,
                1,
                1,
                Vec::new(),
            )?
            .encode()?,
        );
    }
    for (index, group) in groups.into_iter().enumerate() {
        let number = u32::try_from(index + 1).map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
        bundles.push(
            Bundle::seal(
                ctx.inner.keys.signing(),
                ctx.inner.device,
                space,
                stamp,
                number,
                count,
                group,
            )?
            .encode()?,
        );
    }
    Ok(bundles)
}

/// Verify the bundle and decide its freshness against this endpoint's marks.
fn open(ctx: &Ctx<'_>, bytes: &[u8]) -> Result<(Bundle, [u8; 32], Option<Outcome>)> {
    let unverified = UnverifiedBundle::decode(bytes)?;
    let exporter = unverified.exporter();
    let key = if exporter == ctx.inner.device {
        ctx.inner.keys.verifying_key()
    } else {
        let principal =
            facts::principal_of(ctx.tx, exporter).ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
        facts::device_key(ctx.tx, ctx.now, principal, exporter)?
    };
    let bundle = unverified.verify(&key)?;
    let id = rtk_proto::tagged_digest("rtk-sdk.bundle", bundle.manifest())?;
    let marks = high_water(ctx, bundle.manifest().space)?;
    let stamp = bundle.manifest().stamp;
    if !stamp.contradicted(&marks).is_empty() {
        tracing::warn!(target: "rtk_sdk", "bundle stamp contradicts this endpoint's feeds");
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    let freshness = if !stamp.rolled_back(&marks).is_empty() {
        Some(Outcome::BundleStale)
    } else if !FreshnessStamp::missing(&marks).is_empty() {
        Some(Outcome::OfflineStale)
    } else {
        None
    };
    Ok((bundle, id, freshness))
}

fn apply_item(
    ctx: &mut Ctx<'_>,
    item: &BundleItem,
    freshness: Option<&Outcome>,
) -> Result<Option<Outcome>> {
    let deliver = match item {
        BundleItem::Sequenced(deliver) => deliver.clone(),
        // A Welcome needs its invitation, a secret envelope the custodian, and an outbound item
        // a sequencer: an endpoint carries them and applies none.
        BundleItem::Welcome { .. } | BundleItem::Secret(_) | BundleItem::Outbound(_) => {
            return Ok(Some(Outcome::CapabilityAbsent));
        }
    };
    let annotation = deliver.annotation.verify(&ctx.inner.trust.broker)?.clone();
    let message = annotation.message_ref();
    let Some(record) = space::find(ctx.tx, annotation.space)? else {
        return Ok(Some(Outcome::NotAdmitted));
    };
    // The ceiling C from the sequencer's timestamp, before anything is shown (§5.1).
    if let Some(ceiling) = record.policy.retention_ceiling
        && annotation.delivered_at.saturating_add(ceiling) <= ctx.now
    {
        return Ok(Some(Outcome::ExpiredUndelivered));
    }
    if annotation.seq <= record.cursor {
        // Already held, or before this device joined.
        return Ok(None);
    }
    let report = receive::process_delivery(ctx, deliver)?;
    if let Some(denial) = report.denial {
        return Ok(Some(denial.outcome));
    }
    if let Some(state) = match freshness {
        Some(Outcome::BundleStale) => Some(InboxState::HistoryOnly),
        Some(Outcome::OfflineStale) => Some(InboxState::Held(Outcome::OfflineStale)),
        _ => None,
    } && let Some(mut entry) = dispatch::inbox_entry(ctx.tx, message)?
    {
        entry.state = state;
        ctx.tx.put(
            kind::INBOX,
            &crate::store::seq_key(message.space, message.seq),
            &entry,
        )?;
    }
    Ok(None)
}

impl Endpoint {
    /// Export a space's held history after `after`, and this device's unsent outbox, as signed
    /// bundles carrying the six-field freshness stamp, split into numbered bundles of at most
    /// `max_len` bytes and `max_items` items (§5.1, C1: ≤ 256 MiB, ≤ 100,000 items).
    pub async fn export_bundle(
        &self,
        space: SpaceId,
        after: Seq,
        max_len: usize,
        max_items: usize,
    ) -> Result<Vec<Vec<u8>>> {
        self.run(move |ctx| export(ctx, space, after, max_len, max_items))
            .await
    }

    /// Import a bundle file (§5.1): verify it, compare its stamp with this endpoint's marks, and
    /// apply each item exactly once through the validation pipeline, recording each in the
    /// durable progress table before the next (failpoint `import.after_item` follows each
    /// item's commit). Oversized input is refused before anything is applied.
    pub async fn import_bundle(&self, bytes: Vec<u8>) -> Result<BundleImport> {
        let (count, id, freshness) = self
            .run(move |ctx| {
                let (bundle, id, freshness) = open(ctx, &bytes)?;
                let count = bundle.items().len();
                ctx.tx
                    .put_with_secret(kind::IMPORT, &id, &(count as u64), Some(&bytes))?;
                Ok((count, id, freshness))
            })
            .await?;
        let mut items = Vec::with_capacity(count);
        for index in 0..count {
            let freshness = freshness.clone();
            let outcome = self
                .run_changed(move |ctx| {
                    let key = progress_key(&id, index);
                    if let Some(progress) = ctx.tx.get::<Progress>(kind::IMPORT_PROGRESS, &key)? {
                        return Ok(progress.outcome.map(|_| Outcome::Unknown));
                    }
                    let bytes = ctx
                        .tx
                        .get_secret(kind::IMPORT, &id)?
                        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                    let bundle = UnverifiedBundle::decode(&bytes)?;
                    let exporter_key = if bundle.exporter() == ctx.inner.device {
                        ctx.inner.keys.verifying_key()
                    } else {
                        let principal = facts::principal_of(ctx.tx, bundle.exporter())
                            .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
                        facts::device_key(ctx.tx, ctx.now, principal, bundle.exporter())?
                    };
                    let bundle = bundle.verify(&exporter_key)?;
                    let item = bundle
                        .items()
                        .get(index)
                        .ok_or(SdkError::Outcome(Outcome::Malformed))?;
                    let outcome = match apply_item(ctx, item, freshness.as_ref()) {
                        Ok(outcome) => outcome,
                        Err(error) => Some(error.outcome()),
                    };
                    ctx.tx.put(
                        kind::IMPORT_PROGRESS,
                        &key,
                        &Progress {
                            outcome: outcome.as_ref().map(|o| match o {
                                Outcome::CapabilityAbsent => ProgressOutcome::Skipped,
                                _ => ProgressOutcome::Refused,
                            }),
                        },
                    )?;
                    Ok(outcome)
                })
                .await?;
            rtk_env::failpoint!("import.after_item")?;
            items.push(ImportedItem { index, outcome });
        }
        self.run(move |ctx| {
            ctx.tx.clear_secret(kind::IMPORT, &id)?;
            Ok(())
        })
        .await?;
        Ok(BundleImport {
            bundle: id,
            freshness,
            items,
        })
    }

    /// Release content imported `offline-stale` once every mark is synchronized.
    pub async fn release_offline_stale(&self) -> Result<usize> {
        self.run_changed(|ctx| {
            let marks = facts::marks(ctx.tx)?;
            if marks.revocation.is_none() || marks.burn.is_none() || marks.kt.is_none() {
                return Err(SdkError::Outcome(Outcome::OfflineStale));
            }
            let entries: Vec<(Vec<u8>, dispatch::InboxEntry)> = ctx.tx.scan(kind::INBOX, &[])?;
            let mut released = 0;
            for (key, mut entry) in entries {
                if entry.state == InboxState::Held(Outcome::OfflineStale) {
                    entry.state = InboxState::Pending;
                    ctx.tx.put(kind::INBOX, &key, &entry)?;
                    released += 1;
                }
            }
            Ok(released)
        })
        .await
    }
}
