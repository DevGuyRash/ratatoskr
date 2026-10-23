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
    /// None when applied; `Some` with the typed reason otherwise. An item a previous import
    /// already processed is reported as it was then and changes nothing.
    pub outcome: Option<Outcome>,
}

/// One processed item: applied (`None`) or why not.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Progress {
    outcome: Option<Outcome>,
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
        sequencer_generation: facts::sequencer_generation(ctx.tx, space)?,
        policy_generation: record.map(|r| r.policy.generation),
        burn_feed_head: marks.burn.map(|(head, _)| head),
        revocation_feed_head: marks.revocation.map(|(head, _)| head),
        kt_head: marks.kt,
    })
}

fn stamp(ctx: &Ctx<'_>, space: SpaceId) -> Result<FreshnessStamp> {
    let record = space::load(ctx.tx, space)?;
    let marks = facts::marks(ctx.tx)?;
    let stamp = FreshnessStamp {
        sequencer_generation: facts::sequencer_generation(ctx.tx, space)?.unwrap_or(Generation(0)),
        policy_generation: record.policy.generation,
        burn_feed_head: marks.burn.map_or_else(zero_head, |(head, _)| head),
        revocation_feed_head: marks.revocation.map_or_else(zero_head, |(head, _)| head),
        kt_head: marks.kt.unwrap_or(KtTreeHead {
            tree_size: 0,
            root_hash: [0; 32],
        }),
        exported_at: ctx.now,
    };
    Ok(stamp)
}

fn export(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    after: Seq,
    max_len: usize,
    max_items: usize,
    include_outbox: bool,
) -> Result<Vec<Vec<u8>>> {
    let stamp = stamp(ctx, space)?;
    let mut items = Vec::new();
    let held: Vec<(Vec<u8>, receive::MessageRecord)> =
        ctx.tx.scan(kind::MESSAGE, space.as_bytes())?;
    for (_, message) in held {
        if message.annotation.statement.seq <= after {
            continue;
        }
        // Refused items travel too (the importer validates every item itself). A burned
        // message, or one this endpoint held only as a header, travels as its authenticated
        // header alone: no content, but the importer's cursor and sender chains move past it.
        // A trigger that elapsed burns the copy here first: an export is a content boundary.
        let has_content = message.has_content();
        let burned_now = has_content
            && dispatch::retention_gate(ctx, message.reference())? == Err(Outcome::TargetBurned);
        // A secret travels with its message. A body this endpoint kept and cannot read fails the
        // export; it is not left out of it, as if the message had none.
        let secret = if !burned_now && has_content {
            receive::verdict(receive::held_body(ctx.tx, &message))?
                .ok()
                .and_then(|body| {
                    if let rtk_proto::Payload::Secret(payload) = body.payload {
                        Some(payload)
                    } else {
                        None
                    }
                })
        } else {
            None
        };
        let mls = if message.status == MessageStatus::Burned || burned_now {
            Vec::new()
        } else {
            message.mls
        };
        items.push(BundleItem::Sequenced(Deliver {
            annotation: message.annotation,
            header: message.header,
            mls,
        }));
        if let Some(secret) = secret {
            items.push(BundleItem::Secret(secret));
        }
    }
    // Sends written while offline travel as outbound items addressed to the sequencer, each
    // signed whole by this device so that whoever carries the bundle can change none of it.
    let outbound = if include_outbox && crate::recovery_evidence::require_ready(ctx).is_ok() {
        outbox::prepare_queued(ctx, space)?;
        outbox::entries(ctx.tx, space)?
    } else {
        Vec::new()
    };
    for entry in outbound {
        if let EntryState::Prepared {
            header,
            mls,
            generation,
        } = entry.state
        {
            items.push(BundleItem::SignedOutbound(rtk_proto::Signed::sign(
                rtk_proto::SendMessage {
                    header,
                    mls,
                    device_generation: generation,
                },
                ctx.inner.keys().signing(),
            )?));
        }
    }
    let settings = ctx.operational()?;
    let groups = split_export(
        items,
        max_len
            .min(MAX_BUNDLE_LEN)
            .min(usize::try_from(settings.bundle_max_size).unwrap_or(usize::MAX)),
        max_items
            .min(MAX_BUNDLE_ITEMS)
            .min(usize::try_from(settings.bundle_max_items).unwrap_or(usize::MAX)),
    )?;
    let count =
        u32::try_from(groups.len().max(1)).map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
    let mut bundles = Vec::new();
    if groups.is_empty() {
        bundles.push(
            Bundle::seal(
                ctx.inner.keys().signing(),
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
                ctx.inner.keys().signing(),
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
        ctx.inner.keys().verifying_key()
    } else {
        let principal = facts::principal_of(ctx.tx, exporter)?
            .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
        facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, principal, exporter)?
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
    bundle: [u8; 32],
    index: usize,
    bundle_space: SpaceId,
    welcomes: &[crate::Welcome],
) -> Result<Option<Outcome>> {
    let deliver = match item {
        BundleItem::Sequenced(deliver) => deliver.clone(),
        BundleItem::Welcome {
            space,
            invitee,
            mls,
        } => {
            if freshness == Some(&Outcome::BundleStale) {
                return Ok(Some(Outcome::BundleStale));
            }
            let welcome = welcomes
                .iter()
                .find(|w| w.invitation.statement.space == *space && w.welcome == *mls)
                .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
            if *invitee != ctx.inner.device || *space != bundle_space {
                return Err(Outcome::NotAdmitted.into());
            }
            crate::space::accept_welcome(ctx, welcome.clone())?;
            return Ok(None);
        }
        BundleItem::Secret(payload) => {
            if let Some(outcome) = freshness {
                return Ok(Some(outcome.clone()));
            }
            let digest = rtk_proto::tagged_digest("ratatoskr.sdk.bundled-secret", payload)?;
            ctx.tx.put(
                "bundle-secret-handoff",
                &progress_key(&bundle, index),
                &(bundle_space, digest),
            )?;
            return Ok(None);
        }
        // These are carried for the sequencer and confer no authority at an endpoint.
        BundleItem::Outbound(_) | BundleItem::SignedOutbound(_) => {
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
    // Applied in sequence order like any delivery; an item past a gap waits for it.
    match receive::take(
        ctx,
        receive::Sequenced::Delivery {
            deliver: Box::new(deliver),
            freshness: freshness.cloned(),
        },
    )? {
        receive::Taken::Applied(reports) => Ok(reports
            .into_iter()
            .find(|report| report.message == message)
            .and_then(|report| report.denial)
            .map(|denial| denial.outcome)),
        receive::Taken::Held => Ok(Some(Outcome::DependencyMissing)),
        // Already held, or before this device joined.
        receive::Taken::Already => Ok(None),
    }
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
        self.export_bundle_with_options(space, after, max_len, max_items, true)
            .await
    }

    /// Export a bounded bundle with an explicit decision about whether this endpoint's queued
    /// outbound messages are included. The daemon transfer operation exposes this as
    /// `include_outbox`; the default API above retains the historical include-outbox behavior.
    pub async fn export_bundle_with_options(
        &self,
        space: SpaceId,
        after: Seq,
        max_len: usize,
        max_items: usize,
        include_outbox: bool,
    ) -> Result<Vec<Vec<u8>>> {
        self.run(move |ctx| export(ctx, space, after, max_len, max_items, include_outbox))
            .await
    }

    /// Import a bundle file (§5.1): verify it, compare its stamp with this endpoint's marks, and
    /// apply each item exactly once through the validation pipeline. Each item is applied in its
    /// own transaction together with its row in the durable progress table, so a crash resumes
    /// at the first unrecorded item and a repeated import changes nothing (failpoint
    /// `import.after_item` follows each item's commit). Oversized input is refused before
    /// anything is applied.
    pub async fn import_bundle(&self, bytes: Vec<u8>) -> Result<BundleImport> {
        self.import_bundle_with_welcomes(bytes, Vec::new()).await
    }

    /// MLS Welcomes travel in the core bundle unchanged. Their invitation, broker commit
    /// annotation and checkpoint bindings accompany the file through this verified input
    /// seam; no unsigned sequence field can establish the new cursor.
    pub async fn import_bundle_with_welcomes(
        &self,
        bytes: Vec<u8>,
        welcomes: Vec<crate::Welcome>,
    ) -> Result<BundleImport> {
        if welcomes.len() > 64
            || welcomes
                .iter()
                .any(|w| w.welcome.len() > rtk_proto::MAX_FRAME_LEN)
        {
            return Err(Outcome::Overloaded.into());
        }
        let (items, id, freshness, bundle_space) = self
            .run(move |ctx| {
                let settings = ctx.operational()?;
                if bytes.len() as u64 > settings.bundle_max_size {
                    return Err(Outcome::BoundViolated {
                        parameter: rtk_types::Param::BundleMaxSize,
                    }
                    .into());
                }
                let (bundle, id, freshness) = open(ctx, &bytes)?;
                if bundle.items().len() as u64 > settings.bundle_max_items {
                    return Err(Outcome::BoundViolated {
                        parameter: rtk_types::Param::BundleMaxItems,
                    }
                    .into());
                }
                Ok((
                    bundle.items().to_vec(),
                    id,
                    freshness,
                    bundle.manifest().space,
                ))
            })
            .await?;
        let mut report = Vec::with_capacity(items.len());
        for (index, item) in items.into_iter().enumerate() {
            let freshness = freshness.clone();
            let welcomes = welcomes.clone();
            let outcome = self
                .run_changed(move |ctx| {
                    let key = progress_key(&id, index);
                    if let Some(progress) = ctx.tx.get::<Progress>(kind::IMPORT_PROGRESS, &key)? {
                        return Ok(progress.outcome);
                    }
                    let outcome = match apply_item(
                        ctx,
                        &item,
                        freshness.as_ref(),
                        id,
                        index,
                        bundle_space,
                        &welcomes,
                    ) {
                        Ok(outcome) => outcome,
                        Err(error) if receive::item_error(&error) => Some(error.outcome()),
                        Err(error) => return Err(error),
                    };
                    if matches!(item, BundleItem::Welcome { .. } | BundleItem::Secret(_))
                        && matches!(
                            outcome,
                            Some(Outcome::PolicyInputStale | Outcome::OfflineStale)
                        )
                    {
                        return Ok(outcome);
                    }
                    ctx.tx.put(
                        kind::IMPORT_PROGRESS,
                        &key,
                        &Progress {
                            outcome: outcome.clone(),
                        },
                    )?;
                    Ok(outcome)
                })
                .await?;
            rtk_env::failpoint!("import.after_item")?;
            report.push(ImportedItem { index, outcome });
        }
        Ok(BundleImport {
            bundle: id,
            freshness,
            items: report,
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
            for (_, mut entry) in entries {
                if entry.state == InboxState::Held(Outcome::OfflineStale) {
                    entry.state = InboxState::Pending;
                    dispatch::store_entry(ctx.tx, &entry)?;
                    released += 1;
                }
            }
            Ok(released)
        })
        .await
    }
}

impl Endpoint {
    /// Export an HPKE-encrypted Welcome in the standard bundle format. Carry the returned
    /// file together with the original `Welcome` binding into `import_bundle_with_welcomes`.
    pub async fn export_welcome_bundle(
        &self,
        welcome: crate::Welcome,
        invitee_device: rtk_types::DeviceId,
    ) -> Result<Vec<u8>> {
        self.run(move |ctx| {
            let space = welcome.invitation.statement.space;
            let principal = crate::facts::principal_of(ctx.tx, invitee_device)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            if principal != welcome.invitation.statement.invitee {
                return Err(Outcome::NotAdmitted.into());
            }
            Ok(Bundle::seal(
                ctx.inner.keys().signing(),
                ctx.inner.device,
                space,
                stamp(ctx, space)?,
                1,
                1,
                vec![BundleItem::Welcome {
                    space,
                    invitee: invitee_device,
                    mls: welcome.welcome,
                }],
            )?
            .encode()?)
        })
        .await
    }
    /// Bind a bundle envelope to its authenticated sequenced message before handing it to
    /// the custodian. Identical envelopes in different messages never select a source by guess.
    pub async fn bundle_secret_for_custodian(
        &self,
        bundle: [u8; 32],
        index: usize,
        message: rtk_types::MessageRef,
        custodian: rtk_crypto::X25519Public,
    ) -> Result<crate::VerifiedSecret> {
        self.run(move |ctx| {
            let (space, digest): (SpaceId, [u8; 32]) = ctx
                .tx
                .get("bundle-secret-handoff", &progress_key(&bundle, index))?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if message.space != space {
                return Err(Outcome::TargetMismatch.into());
            }
            let held = receive::message(ctx.tx, space, message.seq)?
                .filter(|held| held.reference() == message)
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            let body = receive::held_body(ctx.tx, &held)?;
            let rtk_proto::Payload::Secret(payload) = body.payload else {
                return Err(Outcome::TargetMismatch.into());
            };
            if rtk_proto::tagged_digest("ratatoskr.sdk.bundled-secret", &payload)? != digest {
                return Err(Outcome::TargetMismatch.into());
            }
            Ok(())
        })
        .await?;
        self.secret_for_custodian(message, custodian).await
    }
}

impl crate::BrokerClient {
    /// Carry a bundle's outbound sends to the sequencer (§5.1): a member that was offline wrote
    /// them into its bundle, addressed to the sequencer, and whoever imports the bundle while
    /// connected submits them. Only the exporter's own sends travel, each signed whole by the
    /// exporter's device and carried with its certificate and credential as this endpoint holds
    /// them, and the sequencer checks and deduplicates each exactly as if its sender had sent it;
    /// the carrier can change none of it and gains nothing by it. An outbound item without its
    /// sender's signature is not carried (`signature-invalid`). Each outbound item's result is
    /// returned by its index: `None` when sequenced (or already sequenced), otherwise the typed
    /// refusal. One item's refusal never stops the others.
    pub async fn relay_bundle(&self, bytes: Vec<u8>) -> Result<Vec<ImportedItem>> {
        let outbound = self
            .endpoint
            .run(move |ctx| {
                let (bundle, _, _) = open(ctx, &bytes)?;
                let exporter = bundle.manifest().exporter;
                let space = bundle.manifest().space;
                let mut relayed = Vec::new();
                for (index, item) in bundle.items().iter().enumerate() {
                    let message = match item {
                        BundleItem::SignedOutbound(message) => message,
                        BundleItem::Outbound(_) => {
                            relayed.push((index, Err(Outcome::SignatureInvalid)));
                            continue;
                        }
                        _ => continue,
                    };
                    let header = &message.statement.header.statement;
                    if header.sender_device != exporter || header.space != space {
                        relayed.push((index, Err(Outcome::HeaderMismatch)));
                        continue;
                    }
                    let principal = facts::principal_of(ctx.tx, exporter)?
                        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
                    let facts = facts::load(ctx.tx, principal)?
                        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
                    let certificate = facts
                        .entry(exporter)
                        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?
                        .certificate
                        .clone();
                    relayed.push((
                        index,
                        Ok(rtk_broker::wire::RelayedSend {
                            message: message.clone(),
                            certificate,
                            credential: facts.credential.clone(),
                        }),
                    ));
                }
                Ok(relayed)
            })
            .await?;
        let mut results = Vec::with_capacity(outbound.len());
        for (index, relayed) in outbound {
            let outcome = match relayed {
                Err(outcome) => Some(outcome),
                Ok(relayed) => match self
                    .request::<_, rtk_proto::SendAccepted>(
                        &relayed,
                        std::time::Duration::from_secs(10),
                    )
                    .await
                {
                    Ok(accepted) => accepted
                        .receipt
                        .verify(&self.endpoint.inner.trust.broker)
                        .err()
                        .map(|_| Outcome::SignatureInvalid),
                    Err(error) => Some(error.outcome()),
                },
            };
            results.push(ImportedItem { index, outcome });
        }
        Ok(results)
    }
}
