//! Bundles (§5.1): signed frames as files for offline transport, with the exporter's freshness
//! stamp. A bundle is transport, not authority: every item is validated exactly as a network
//! delivery is. An importer holding a higher mark than the stamp takes the content as history
//! only (`bundle-stale`); one with no marks shows it `offline-stale` until its feeds sync. Each
//! item is recorded in a durable progress table in the same transaction that applies it, so a
//! crash resumes without re-applying and a repeated import changes nothing.

use rtk_broker::wire::NoticeDeliver;
use rtk_crypto::{AeadKey, AeadNonce};
use rtk_env::log::{Step, note};
use rtk_identity::DeviceSetChange;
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

impl BundleImport {
    /// Classify an authenticated manifest against the endpoint's durable marks (§5.1).
    pub fn freshness(stamp: &FreshnessStamp, marks: &HighWaterMarks) -> Result<Option<Outcome>> {
        if !stamp.contradicted(marks).is_empty() {
            note!(
                Refused,
                Step::Reception,
                "bundle stamp contradicts this endpoint's feeds",
                feeds = stamp.contradicted(marks).len()
            );
            return Err(SdkError::Outcome(Outcome::PolicyDenied));
        }
        let freshness = if !stamp.rolled_back(marks).is_empty() {
            Some(Outcome::BundleStale)
        } else if !FreshnessStamp::missing(marks).is_empty() {
            Some(Outcome::OfflineStale)
        } else {
            None
        };
        Ok(freshness)
    }

    /// Reject a file before decoding and recheck the signed item count before any write.
    pub fn check_limits(
        settings: &rtk_types::OperationalDefaults,
        bytes: u64,
        items: u64,
    ) -> Result<()> {
        if bytes > settings.bundle_max_size {
            return Err(Outcome::BoundViolated {
                parameter: rtk_types::Param::BundleMaxSize,
            }
            .into());
        }
        if items > settings.bundle_max_items {
            return Err(Outcome::BoundViolated {
                parameter: rtk_types::Param::BundleMaxItems,
            }
            .into());
        }
        Ok(())
    }
}

/// One item's result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedItem {
    /// Its index in the bundle.
    pub index: usize,
    /// None when applied; `Some` with the typed reason otherwise. An item a previous import
    /// already processed is reported as it was then and changes nothing.
    pub outcome: Option<Outcome>,
    /// Space and first missing position when this delivery was durably buffered.
    pub waiting_for: Option<(SpaceId, Seq)>,
    /// Content accepted as history or held offline-stale.
    pub history: bool,
}

/// One processed item: applied (`None`) or why not.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Progress {
    outcome: Option<Outcome>,
    #[serde(default)]
    waiting_for: Option<Seq>,
    #[serde(default)]
    history: bool,
}

fn progress_key(bundle: &[u8; 32], index: usize) -> Vec<u8> {
    let mut key = bundle.to_vec();
    key.extend_from_slice(&(index as u64).to_be_bytes());
    key
}

impl Progress {
    /// A gap can mean a buffered delivery or one that was too far ahead to keep.
    /// Check old rows too: earlier imports recorded both as dependency-missing.
    fn retained(&mut self, ctx: &Ctx<'_>, item: &BundleItem) -> Result<bool> {
        // The private binding is outside the courier file and its progress
        // key. A corrected binding can accompany the very same file.
        if matches!(item, BundleItem::Welcome { .. })
            && !matches!(
                self.outcome,
                None | Some(Outcome::DeclinedByRecipientPolicy | Outcome::BundleStale)
            )
        {
            return Ok(false);
        }
        // A separately carried Welcome can arrive later. Retry through the
        // ordinary receive path, whose cursor excludes pre-admission history.
        if matches!(item, BundleItem::Sequenced(_) | BundleItem::BrokerNotice(_))
            && self.outcome == Some(Outcome::NotAdmitted)
        {
            return Ok(false);
        }
        if matches!(
            self.outcome,
            Some(Outcome::DependencyMissing | Outcome::BurnConflictsRetentionFloor)
        ) {
            let notice;
            let at = match item {
                BundleItem::Sequenced(delivery) => &delivery.annotation.statement,
                BundleItem::BrokerNotice(bytes) => {
                    notice = rtk_codec::from_slice::<NoticeDeliver>(bytes)?;
                    &notice.annotation.statement
                }
                _ => return Ok(true),
            };
            if let Some(record) = space::find(ctx.tx, at.space)?
                && at.seq > record.cursor
            {
                // Older importers judged a new floor against the old ceiling
                // before the policy change could reach the cursor.
                if self.outcome == Some(Outcome::BurnConflictsRetentionFloor)
                    || !ctx
                        .tx
                        .exists(kind::AHEAD, &crate::store::seq_key(at.space, at.seq))?
                {
                    return Ok(false);
                }
                self.waiting_for.get_or_insert(Seq(record.cursor.0 + 1));
            }
        }
        Ok(true)
    }
}

/// The manifest warning covers the file. Count only content actually restricted
/// by it, not a successful relay, a commit or a message already held live.
fn restricted(ctx: &Ctx<'_>, item: &BundleItem, freshness: Option<&Outcome>) -> Result<bool> {
    let BundleItem::Sequenced(delivery) = item else {
        return Ok(false);
    };
    let message = delivery.annotation.statement.message_ref();
    Ok(match freshness {
        Some(Outcome::BundleStale) => receive::message(ctx.tx, message.space, message.seq)?
            .is_some_and(|held| {
                held.reference() == message && held.status == MessageStatus::HistoryOnly
            }),
        Some(Outcome::OfflineStale) => offline_stale(ctx.tx, message)?,
        _ => false,
    })
}

pub(crate) fn zero_head() -> FeedHead {
    FeedHead {
        position: 0,
        hash: [0; 32],
    }
}

/// How far this endpoint is in what a file about `space` is compared on.
///
/// The broker's one signed head covers every journal it reads for a device, that of the device's own
/// principal among them. So it says nothing to another member: at the same position each has another
/// hash. A space's own journal is the same for all of its members, and holds every burn and every
/// revocation that this feed brings about the space.
fn high_water(ctx: &Ctx<'_>, space: SpaceId) -> Result<HighWaterMarks> {
    // Compare the same log at both ends. Two home logs of equal size
    // routinely have different roots, which would look like a fork.
    let marks = match crate::sequencer::partner(ctx.tx, space)? {
        Some(partner) => facts::partner_marks(ctx.tx, &partner)?,
        None => facts::stored_marks(ctx.tx)?,
    };
    let read = crate::secret_gate::space_feed_head(ctx, space)?;
    let record = space::find(ctx.tx, space)?;
    Ok(HighWaterMarks {
        sequencer_generation: facts::sequencer_generation(ctx.tx, space)?,
        policy_generation: record.map(|r| r.policy.generation),
        burn_feed_head: marks.burn.map(|(head, _)| read.unwrap_or(head)),
        revocation_feed_head: marks.revocation.map(|(head, _)| read.unwrap_or(head)),
        kt_head: marks.kt,
    })
}

fn stamp(ctx: &Ctx<'_>, space: SpaceId) -> Result<FreshnessStamp> {
    let record = space::load(ctx.tx, space)?;
    let marks = high_water(ctx, space)?;
    Ok(FreshnessStamp {
        sequencer_generation: marks.sequencer_generation.unwrap_or(Generation(0)),
        policy_generation: record.policy.generation,
        burn_feed_head: marks.burn_feed_head.unwrap_or_else(zero_head),
        revocation_feed_head: marks.revocation_feed_head.unwrap_or_else(zero_head),
        kt_head: marks.kt_head.unwrap_or(KtTreeHead {
            tree_size: 0,
            root_hash: [0; 32],
        }),
        exported_at: ctx.now,
    })
}

// A transparent frame is signed for a broker that may read it (§6.2). Only
// members of its original epoch should be able to recover it from a bundle.
// Bind the key to the signed header and leave the MLS ratchets untouched.
fn frame_key(ctx: &mut Ctx<'_>, header: &rtk_proto::SignedHeader) -> Result<AeadKey> {
    let digest = header.digest()?;
    let secret = crate::endpoint::with_space_mls(ctx, header.statement.space, |p, v| {
        Ok(
            rtk_mls::Group::from_space(header.statement.space).export_secret(
                p,
                rtk_mls::ExporterPurpose::Bundle,
                digest.as_bytes(),
                v,
            )?,
        )
    })?;
    Ok(AeadKey::from_bytes(zeroize::Zeroizing::new(
        secret
            .as_bytes()
            .try_into()
            .map_err(|_| crate::store::corrupt("bundle key"))?,
    )))
}

fn needs_protection(ctx: &Ctx<'_>, header: &rtk_proto::SignedHeader, frame: &[u8]) -> Result<bool> {
    if frame.is_empty() || !rtk_proto::travels_clear(&header.statement.kind) {
        return Ok(false);
    }
    crate::transparent::travels(
        &space::load(ctx.tx, header.statement.space)?,
        &header.statement.kind,
    )
}

/// Keep the ciphertext while the epoch is available, never its key.
pub(crate) fn protect(
    ctx: &mut Ctx<'_>,
    header: &rtk_proto::SignedHeader,
    frame: &[u8],
) -> Result<Vec<u8>> {
    if !needs_protection(ctx, header, frame)? {
        return Ok(Vec::new());
    }
    let key = frame_key(ctx, header)?;
    let nonce = AeadNonce::random(ctx.rng);
    let sealed = key.seal(&nonce, &header.aad()?, frame)?;
    Ok(rtk_codec::to_vec(&(
        nonce.0,
        serde_bytes::Bytes::new(&sealed),
    ))?)
}

pub(crate) fn uncover(
    ctx: &mut Ctx<'_>,
    header: &rtk_proto::SignedHeader,
    frame: &mut Vec<u8>,
) -> Result<()> {
    if !needs_protection(ctx, header, frame)? {
        return Ok(());
    }
    let (nonce, sealed): ([u8; 12], serde_bytes::ByteBuf) = rtk_codec::from_slice_with_limits(
        frame,
        rtk_codec::Limits {
            max_size: frame.len(),
            ..Default::default()
        },
    )?;
    let mut opened = frame_key(ctx, header)?.open(&AeadNonce(nonce), &header.aad()?, &sealed)?;
    *frame = std::mem::take(&mut *opened);
    Ok(())
}

fn export_items(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    after: Seq,
    through: Seq,
    include_outbox: bool,
) -> Result<Vec<BundleItem>> {
    let mut items = crate::contact::bundled_welcomes(ctx, space, after)?;
    // A successor cannot sign for its predecessor. Supply the original
    // server notices in sequence between messages (§18.4). Keep the older
    // bundle vocabulary for spaces without a succession policy.
    let notices = if space::load(ctx.tx, space)?.policy.succession.is_some() {
        ctx.tx.scan_after::<NoticeDeliver>(
            crate::native_broker::NOTICE,
            space.as_bytes(),
            Some(&crate::store::seq_key(space, after)),
            usize::MAX,
        )?
    } else {
        Vec::new()
    };
    let mut notices = notices.into_iter().peekable();
    let mut before = |ctx: &Ctx<'_>, items: &mut Vec<BundleItem>, limit: Seq| -> Result<()> {
        while let Some((key, notice)) =
            notices.next_if(|(_, n)| n.annotation.statement.seq <= limit)
        {
            let at = &notice.annotation.statement;
            if at.space != space || key != crate::store::seq_key(space, at.seq) {
                return Err(crate::store::corrupt("bundle notice position"));
            }
            crate::native_broker::verify_notice(ctx, &notice)?;
            items.push(BundleItem::BrokerNotice(rtk_codec::to_vec(&notice)?));
        }
        Ok(())
    };
    let held: Vec<(Vec<u8>, receive::MessageRecord)> =
        ctx.tx.scan(kind::MESSAGE, space.as_bytes())?;
    let record = space::load(ctx.tx, space)?;
    for (_, message) in held {
        if message.annotation.statement.seq <= after || message.annotation.statement.seq > through {
            continue;
        }
        before(ctx, &mut items, message.annotation.statement.seq)?;
        // Refused items travel too (the importer validates every item itself). A burned
        // message, or one this endpoint held only as a header, travels as its authenticated
        // header alone. The receiver waits for server evidence before advancing past
        // an addressed claim transition that has no body (§5.1, §6.9).
        // A trigger that elapsed burns the copy here first: an export is a content boundary.
        let has_content = message.has_content();
        // Retention can require the bytes to remain here while forbidding
        // their release. A file is no exception to that hold.
        let withheld = has_content && dispatch::retention_gate(ctx, message.reference())?.is_err();
        // A secret travels with its message. A body this endpoint kept and cannot read fails the
        // export; it is not left out of it, as if the message had none.
        let secret = if !withheld && has_content {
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
        let mls = if message.status == MessageStatus::Burned
            || withheld
            || message.mls.is_empty()
            || crate::burn::frame_quotes(ctx.tx, &message)?
        {
            Vec::new()
        } else if crate::transparent::travels(&record, &message.header.statement.kind)? {
            // The room can become public later. Never fall back to the broker frame.
            message.bundled
        } else if rtk_proto::ClearMessage::decode(&message.mls).is_ok() {
            // A denied frame in the wrong form is unsafe even in a sealed room.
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
    before(ctx, &mut items, through)?;
    // Sends written while offline travel as outbound items addressed to the sequencer, each
    // signed whole by this device so that whoever carries the bundle can change none of it.
    let outbound = if include_outbox && crate::recovery_evidence::require_ready(ctx).is_ok() {
        outbox::prepare_queued(ctx, space)?;
        outbox::entries(ctx.tx, space)?
    } else {
        Vec::new()
    };
    for entry in outbound {
        if !matches!(entry.state, EntryState::Prepared { .. }) {
            continue;
        }
        let commit = purpose_of(&entry);
        let Some(message) = outbox::for_release(ctx, entry)? else {
            break;
        };
        if let Some((id, purpose)) = commit {
            // One that the sequencer would refuse holds up what was signed behind it, here as there.
            let commit = crate::native_broker::membership_commit(ctx, id, purpose, message)?;
            if let Err(outcome) =
                receive::verdict(crate::native_broker::require_admitted(ctx, &commit))?
            {
                note!(
                    Warn,
                    Step::Outbox,
                    "a change of membership holds up what is exported behind it",
                    space = commit.header.statement.space,
                    outcome
                );
                break;
            }
            let signed = rtk_proto::Signed::sign(commit, ctx.inner.keys().signing())?;
            items.push(BundleItem::SignedCommit(rtk_codec::to_vec(&signed)?));
            continue;
        }
        // The broker must verify the original send after a connected member opens it.
        let mut signed = rtk_proto::Signed::sign(message, ctx.inner.keys().signing())?;
        let send = &mut signed.statement;
        let sealed = protect(ctx, &send.header, &send.mls)?;
        if !sealed.is_empty() {
            send.mls = sealed;
        }
        items.push(BundleItem::SignedOutbound(signed));
    }
    Ok(items)
}

fn split(
    ctx: &Ctx<'_>,
    items: Vec<BundleItem>,
    max_len: usize,
    max_items: usize,
) -> Result<Vec<Vec<BundleItem>>> {
    let settings = ctx.operational()?;
    let mut groups = split_export(
        items,
        max_len
            .min(MAX_BUNDLE_LEN)
            .min(usize::try_from(settings.bundle_max_size).unwrap_or(usize::MAX))
            .saturating_sub(exporter_proof(ctx)?.len()),
        max_items
            .min(MAX_BUNDLE_ITEMS)
            .min(usize::try_from(settings.bundle_max_items).unwrap_or(usize::MAX)),
    )?;
    // Even an empty space exports a signed manifest.
    if groups.is_empty() {
        groups.push(Vec::new());
    }
    Ok(groups)
}

type SignedCommit = rtk_proto::Signed<rtk_broker::wire::MembershipCommit>;

/// What a commit entry does, and nothing of a message.
fn purpose_of(entry: &outbox::OutboxEntry) -> Option<(outbox::OutboxId, space::CommitPurpose)> {
    match &entry.kind {
        outbox::EntryKind::Commit(purpose) => Some((entry.id, (**purpose).clone())),
        outbox::EntryKind::Message => None,
    }
}

/// A staged send: its signature, and the sealed file uses that the signature covers. They are sealed
/// afresh on every release (§7.9), so a send released again is compared with those of the file.
struct HandedSend {
    id: outbox::OutboxId,
    signature: rtk_crypto::Signature,
    file_instruction: Option<rtk_proto::Signed<rtk_proto::files::FileInstruction>>,
}

/// What the files selected for private staging give out: outbound sends, and history with its
/// content. The driver must publish all receipts together before giving out any transfer handles.
#[derive(Default)]
#[must_use]
pub struct BundleHandoff {
    sends: Vec<HandedSend>,
    history: Vec<rtk_types::MessageRef>,
}

impl BundleHandoff {
    fn record(&mut self, items: &[BundleItem]) -> Result<()> {
        for item in items {
            match item {
                BundleItem::SignedOutbound(send) => {
                    let id = outbox::OutboxId(send.statement.header.statement.idempotency_key.0);
                    self.sends.push(HandedSend {
                        id,
                        signature: send.signature,
                        file_instruction: send.statement.file_instruction.clone(),
                    });
                }
                BundleItem::SignedCommit(bytes) => {
                    let commit: SignedCommit = rtk_codec::from_slice(bytes)?;
                    self.sends.push(HandedSend {
                        id: outbox::OutboxId(commit.statement.header.statement.idempotency_key.0),
                        signature: commit.signature,
                        file_instruction: None,
                    });
                }
                BundleItem::Sequenced(held) if !held.mls.is_empty() => {
                    self.history.push(held.annotation.statement.message_ref());
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl Endpoint {
    /// Commit the handoff after private staging and before exposing the bytes.
    /// A withdrawal, a relink or a burn during staging invalidates the entire response.
    pub async fn publish_bundles(&self, receipts: Vec<BundleHandoff>) -> Result<()> {
        if receipts
            .iter()
            .all(|receipt| receipt.sends.is_empty() && receipt.history.is_empty())
        {
            return Ok(());
        }
        self.run(move |ctx| {
            for message in receipts.iter().flat_map(|receipt| &receipt.history) {
                // A burn took its content, or that of what it quotes, from the record since.
                let held = receive::message(ctx.tx, message.space, message.seq)?
                    .filter(|held| held.reference() == *message && !held.mls.is_empty())
                    .ok_or(Outcome::BundleStale)?;
                if held.has_content() && dispatch::retention_gate(ctx, *message)?.is_err() {
                    note!(
                        Refused,
                        Step::Delivery,
                        "history expired during bundle staging",
                        space = message.space
                    );
                    return Err(Outcome::BundleStale.into());
                }
            }
            for staged in receipts.into_iter().flat_map(|receipt| receipt.sends) {
                let id = staged.id;
                let entry = outbox::load(ctx.tx, id)?.ok_or(Outcome::BundleStale)?;
                if !matches!(entry.state, EntryState::Prepared { .. }) {
                    return Err(Outcome::BundleStale.into());
                }
                let commit = purpose_of(&entry);
                let mut send = outbox::for_release(ctx, entry)?.ok_or(Outcome::BundleStale)?;
                let key = ctx.inner.keys().verifying_key();
                let signature = staged.signature;
                let same = if let Some((id, purpose)) = commit {
                    let statement =
                        crate::native_broker::membership_commit(ctx, id, purpose, send)?;
                    let original = SignedCommit {
                        statement,
                        signature,
                    };
                    original.verify(&key).is_ok()
                } else {
                    send.file_instruction = staged.file_instruction;
                    let original = rtk_proto::Signed {
                        statement: send,
                        signature,
                    };
                    original.verify(&key).is_ok()
                };
                if !same {
                    return Err(Outcome::BundleStale.into());
                }
                crate::transmission::exported(ctx.tx, id)?;
            }
            Ok(())
        })
        .await
    }
}

fn export(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    after: Seq,
    max_len: usize,
    max_items: usize,
    include_outbox: bool,
) -> Result<(Vec<Vec<u8>>, BundleHandoff)> {
    let stamp = stamp(ctx, space)?;
    let items = export_items(ctx, space, after, Seq(u64::MAX), include_outbox)?;
    let groups = split(ctx, items, max_len, max_items)?;
    let count = u32::try_from(groups.len()).map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
    let mut receipt = BundleHandoff::default();
    let files = groups
        .into_iter()
        .zip(1..=count)
        .map(|(items, number)| {
            receipt.record(&items)?;
            seal(ctx, space, stamp, number, count, items)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((files, receipt))
}

fn seal(
    ctx: &Ctx<'_>,
    space: SpaceId,
    stamp: FreshnessStamp,
    number: u32,
    count: u32,
    items: Vec<BundleItem>,
) -> Result<Vec<u8>> {
    Ok(Bundle::seal(
        ctx.inner.keys().signing(),
        ctx.inner.device,
        space,
        stamp,
        number,
        count,
        items,
    )?
    .proving_exporter(exporter_proof(ctx)?)
    .encode()?)
}

/// How the exporting device came by the key that signed the file (§4.5). Whoever imports it may know
/// the principal, and have heard neither of a device added since nor of a changed key.
#[derive(Serialize, Deserialize)]
struct ExporterProof {
    /// The device's certificate for that key: a relay shows it to the sequencer.
    certificate: DeviceProof,
    changes: Vec<DeviceSetChange>,
}

type DeviceProof = rtk_proto::Signed<rtk_proto::DeviceCertificate>;

/// The largest proof written or read. A device changes its key a few times a year.
const MAX_PROOF_LEN: usize = 256 * 1024;

/// Empty for a principal's first device with its first key, which everybody who knows them has.
fn exporter_proof(ctx: &Ctx<'_>) -> Result<Vec<u8>> {
    let identity = ctx.identity()?;
    let principal = identity.certificate.statement.principal;
    let Some(facts) = facts::load(ctx.tx, principal)? else {
        return Ok(Vec::new());
    };
    let changes = crate::device_history::lineage(&facts, ctx.inner.device);
    if changes.is_empty() {
        return Ok(Vec::new());
    }
    let proof = rtk_codec::to_vec(&ExporterProof {
        certificate: identity.certificate,
        changes,
    })?;
    if proof.len() > MAX_PROOF_LEN {
        note!(
            Warn,
            Step::Delivery,
            "the exporter's key history does not fit its file",
            bytes = proof.len()
        );
        return Ok(Vec::new());
    }
    Ok(proof)
}

// The cursor retains positions and fingerprints only. Never cache ciphertext
// across pages: the next export must pass the retention gate again.
#[derive(Serialize, Deserialize)]
struct Window {
    space: SpaceId,
    through: Seq,
    number: u32,
    first: Option<Position>,
    remaining: [u8; 32],
}

#[derive(Serialize, Deserialize, PartialEq)]
enum Position {
    Message(Seq),
    // A Welcome, companion secret or outbound send may start its own page.
    Other([u8; 32]),
}

fn position(item: &BundleItem) -> Result<Position> {
    Ok(match item {
        BundleItem::Sequenced(delivery) => Position::Message(delivery.annotation.statement.seq),
        _ => Position::Other(item_digest(item)?),
    })
}

// The signed header commits to the content and to the files, and stays stable across fresh transport
// nonces and freshly sealed file uses when the next QR page is requested. The signature of the whole
// send covers those uses and does not.
fn item_digest(item: &BundleItem) -> Result<[u8; 32]> {
    Ok(match item {
        BundleItem::SignedOutbound(send) => {
            let send = &send.statement;
            rtk_proto::tagged_digest(
                "rtk-sdk.qr.send",
                &(&send.header, &send.audit, send.device_generation),
            )?
        }
        _ => rtk_proto::tagged_digest("rtk-sdk.qr.item", item)?,
    })
}

fn fingerprint(groups: &[Vec<BundleItem>]) -> Result<[u8; 32]> {
    // Bound each encoding by one QR sequence, even for a long history.
    let mut hashes = Vec::new();
    for group in groups {
        let items = group.iter().map(item_digest).collect::<Result<Vec<_>>>()?;
        hashes.extend(rtk_proto::tagged_digest("rtk-sdk.qr.group", &items)?);
    }
    Ok(rtk_crypto::sha256(&hashes))
}

pub(crate) fn qr_page(
    ctx: &mut Ctx<'_>,
    spaces: &[SpaceId],
    after: Seq,
    include_outbox: bool,
    cursor: Option<String>,
) -> Result<(Vec<u8>, Option<String>, BundleHandoff)> {
    let limit = crate::qr::file_limit(ctx.operational()?.bundle_max_qr_parts);
    let stale = || SdkError::Outcome(Outcome::BundleStale);
    let request = rtk_proto::tagged_digest(
        "rtk-sdk.qr.request",
        &(ctx.inner.device, spaces, after, include_outbox),
    )?;
    let resuming = cursor.is_some();
    let mut windows = if let Some(text) = cursor {
        let bytes = data_encoding::BASE64URL_NOPAD
            .decode(text.as_bytes())
            .map_err(|_| stale())?;
        let (original, windows): ([u8; 32], Vec<Window>) =
            rtk_codec::from_slice(&bytes).map_err(|_| stale())?;
        if original != request || windows.is_empty() || windows.len() > spaces.len() {
            return Err(stale());
        }
        windows
    } else {
        Vec::new()
    };
    let mut page = None;
    let mut receipt = BundleHandoff::default();
    // On the first request fix every space's end in this same transaction.
    // On continuation only the first unfinished space needs to be read.
    let start = if resuming {
        spaces.len() - windows.len()
    } else {
        0
    };
    for &space in &spaces[start..] {
        let previous = if resuming {
            Some(windows.remove(0))
        } else {
            None
        };
        let (through, number) = if let Some(window) = &previous {
            if window.space != space || window.number == 0 {
                return Err(stale());
            }
            (window.through, window.number)
        } else {
            (space::load(ctx.tx, space)?.cursor, 1)
        };
        let first = previous.as_ref().and_then(|w| w.first.as_ref());
        let resume_after = match first {
            Some(Position::Message(seq)) => after.max(Seq(seq.0.saturating_sub(1))),
            _ => after,
        };
        let mut items = export_items(ctx, space, resume_after, through, include_outbox)?;
        if let Some(first) = first {
            let mut index = 0;
            while let Some(item) = items.get(index) {
                if &position(item)? == first {
                    break;
                }
                index += 1;
            }
            if index == items.len() {
                return Err(stale());
            }
            items.drain(..index);
        }
        let mut groups = match split(ctx, items, limit, MAX_BUNDLE_ITEMS) {
            Err(error) if resuming && matches!(error.outcome(), Outcome::BoundViolated { .. }) => {
                return Err(stale());
            }
            result => result?,
        };
        if let Some(window) = previous
            && fingerprint(&groups)? != window.remaining
        {
            return Err(stale());
        }
        let mut next_number = number;
        if page.is_none() {
            let count = number
                .checked_add(u32::try_from(groups.len() - 1).map_err(|_| stale())?)
                .ok_or_else(stale)?;
            let selected = groups.remove(0);
            receipt.record(&selected)?;
            page = Some(seal(
                ctx,
                space,
                stamp(ctx, space)?,
                number,
                count,
                selected,
            )?);
            if !groups.is_empty() {
                next_number = number.checked_add(1).ok_or_else(stale)?;
            }
        }
        if let Some(group) = groups.first() {
            let window = Window {
                space,
                through,
                number: next_number,
                first: group.first().map(position).transpose()?,
                remaining: fingerprint(&groups)?,
            };
            if resuming {
                windows.insert(0, window);
            } else {
                windows.push(window);
            }
        }
        if resuming {
            break;
        }
    }
    let cursor = if windows.is_empty() {
        None
    } else {
        Some(data_encoding::BASE64URL_NOPAD.encode(&rtk_codec::to_vec(&(request, windows))?))
    };
    Ok((page.ok_or_else(stale)?, cursor, receipt))
}

/// A verified bundle, its freshness against this endpoint's marks, and what its exporter shows the
/// sequencer with what it sends.
struct Opened {
    bundle: Bundle,
    id: [u8; 32],
    freshness: Option<Outcome>,
    certificate: Option<DeviceProof>,
}

/// The keys of `exporter` that this endpoint knows, after it heard what the file says of them. That is
/// kept, as if a space had said it: it is signed by devices of the principal that are known here.
fn exporter_keys(
    ctx: &Ctx<'_>,
    bundle: &UnverifiedBundle,
) -> Result<(Vec<rtk_crypto::VerifyingKey>, Option<DeviceProof>)> {
    let (exporter, proof) = (bundle.exporter(), bundle.exporter_proof());
    // Another person's device can have this one's number.
    let signer = facts::signer(ctx.tx, exporter, |key| bundle.is_signed_by(key))?;
    if exporter == ctx.inner.device
        && signer.is_none_or(|by| ctx.principal().is_ok_and(|me| me == by))
    {
        let identity = ctx.identity()?;
        let keys = facts::device_keys_at(
            ctx.tx,
            ctx.now,
            &ctx.inner.trust,
            identity.certificate.statement.principal,
            exporter,
        );
        // Before anything is held of its own principal, the device still has its key.
        let keys =
            receive::verdict(keys)?.unwrap_or_else(|_| vec![ctx.inner.keys().verifying_key()]);
        return Ok((keys, Some(identity.certificate)));
    }
    let mut certificate = None;
    if !proof.is_empty() {
        if proof.len() > MAX_PROOF_LEN {
            return Err(Outcome::Malformed.into());
        }
        let proof: ExporterProof = rtk_codec::from_slice(proof)?;
        let named = &proof.certificate.statement;
        if named.device != exporter {
            return Err(Outcome::Malformed.into());
        }
        crate::device_history::hear_all(ctx, named.principal, proof.changes)?;
        certificate = Some(proof.certificate);
    }
    let signer = match facts::signer(ctx.tx, exporter, |key| bundle.is_signed_by(key))? {
        Some(signer) => Some(signer),
        None => facts::principal_of(ctx.tx, exporter)?,
    };
    let principal = signer.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let keys = facts::device_keys_at(ctx.tx, ctx.now, &ctx.inner.trust, principal, exporter)?;
    let entry = facts::load(ctx.tx, principal)?
        .and_then(|facts| facts.entry(exporter).map(|entry| entry.certificate.clone()));
    let certificate = certificate
        .filter(|shown| {
            let named = &shown.statement;
            named.principal == principal
                && keys.contains(&named.device_key)
                && shown.verify(&named.device_key).is_ok()
        })
        .or(entry);
    Ok((keys, certificate))
}

/// Verify the bundle and decide its freshness against this endpoint's marks. A file can be older than
/// the exporter's last key change, so any key it had while it was active will do.
fn open(ctx: &Ctx<'_>, bytes: &[u8]) -> Result<Opened> {
    let unverified = UnverifiedBundle::decode(bytes)?;
    let (keys, certificate) = exporter_keys(ctx, &unverified)?;
    let key = (keys.iter())
        .find(|key| unverified.is_signed_by(key))
        .ok_or(SdkError::Outcome(Outcome::SignatureInvalid))?;
    let bundle = unverified.verify(key)?;
    let id = rtk_proto::tagged_digest("rtk-sdk.bundle", bundle.manifest())?;
    let marks = high_water(ctx, bundle.manifest().space)?;
    let stamp = bundle.manifest().stamp;
    let freshness = BundleImport::freshness(&stamp, &marks)?;
    Ok(Opened {
        bundle,
        id,
        freshness,
        certificate,
    })
}

// Import records item refusals inside its transaction. A late refusal
// must leave the pending consent, member cards and MLS group as they were.
fn take_welcome(
    ctx: &mut Ctx<'_>,
    take: impl FnOnce(&mut Ctx<'_>) -> Result<Option<Outcome>>,
) -> Result<Option<Outcome>> {
    ctx.tx.raw().execute_batch("SAVEPOINT bundle_welcome")?;
    let result = take(ctx);
    if let Err(error) = &result {
        ctx.tx.raw().execute_batch("ROLLBACK TO bundle_welcome")?;
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Admission,
            "rolled back a refused bundled Welcome",
            outcome = error.outcome()
        );
    }
    ctx.tx.raw().execute_batch("RELEASE bundle_welcome")?;
    result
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
        BundleItem::BrokerNotice(bytes) => {
            // A stale file can supply content as history, never authority.
            if let Some(outcome) = freshness {
                return Ok(Some(outcome.clone()));
            }
            let notice: NoticeDeliver = rtk_codec::from_slice(bytes)?;
            if notice.annotation.statement.space != bundle_space {
                return Err(Outcome::TargetMismatch.into());
            }
            if space::find(ctx.tx, bundle_space)?.is_none() {
                return Ok(Some(Outcome::NotAdmitted));
            }
            crate::native_broker::verify_notice(ctx, &notice)?;
            // A failed delivery must not leave a held item or burn index
            // behind when the surrounding import records the refusal.
            ctx.tx.raw().execute_batch("SAVEPOINT bundle_notice")?;
            let taken = receive::take(ctx, receive::Sequenced::BrokerNotice(Box::new(notice)));
            if taken.is_err() {
                ctx.tx.raw().execute_batch("ROLLBACK TO bundle_notice")?;
            }
            ctx.tx.raw().execute_batch("RELEASE bundle_notice")?;
            return Ok(matches!(taken?, receive::Taken::Held).then_some(Outcome::DependencyMissing));
        }
        BundleItem::SealedWelcome {
            introduction,
            invitee,
            sealed,
        } => {
            if *invitee != ctx.inner.device {
                return Ok(Some(Outcome::NotVisible));
            }
            if freshness == Some(&Outcome::BundleStale) {
                return Ok(Some(Outcome::BundleStale));
            }
            return take_welcome(ctx, |ctx| {
                crate::contact::take_bundled_welcome(ctx, bundle_space, *introduction, sealed)
            });
        }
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
            if space::rules_out(ctx, welcome)? {
                crate::contact::refuse_welcome(ctx, welcome)?;
                return Ok(Some(Outcome::DeclinedByRecipientPolicy));
            }
            return take_welcome(ctx, |ctx| {
                crate::space::accept_welcome(ctx, welcome.clone())?;
                Ok(None)
            });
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
        BundleItem::Outbound(_) => return Ok(Some(Outcome::SignatureInvalid)),
        BundleItem::SignedOutbound(_) | BundleItem::SignedCommit(_) => {
            return Ok(Some(Outcome::CapabilityAbsent));
        }
    };
    let annotation = crate::sequencer::verify_item(ctx, &deliver.annotation)?.clone();
    if annotation.space != bundle_space {
        return Err(Outcome::TargetMismatch.into());
    }
    let message = annotation.message_ref();
    if space::find(ctx.tx, annotation.space)?.is_none() {
        return Ok(Some(Outcome::NotAdmitted));
    }
    // Reject an unbound header before buffering anything.
    if deliver.header.statement.space != bundle_space
        || deliver.header.digest()? != annotation.header_digest
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    // Applied in sequence order like any delivery; an item past a gap waits for it.
    match receive::take(
        ctx,
        receive::Sequenced::Delivery {
            deliver: Box::new(deliver),
            freshness: freshness.cloned(),
            bundled: true,
            join: None,
        },
    )? {
        receive::Taken::Applied(reports) => Ok(reports
            .into_iter()
            .find(|report| report.message == message)
            .and_then(|report| {
                report.denial.map(|denial| denial.outcome).or_else(|| {
                    report
                        .expired_undelivered
                        .then_some(Outcome::ExpiredUndelivered)
                })
            })),
        receive::Taken::Held => Ok(Some(Outcome::DependencyMissing)),
        // Already held, or before this device joined.
        receive::Taken::Already => Ok(None),
    }
}

impl Endpoint {
    /// Export a space's held history after `after`, and this device's unsent outbox, as signed
    /// bundles carrying the six-field freshness stamp. Outbound items stop at the first
    /// held or unlinked send. The numbered bundles each contain at most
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
        let (files, receipt) = self
            .stage_bundle_files(space, after, max_len, max_items, include_outbox)
            .await?;
        self.publish_bundles(vec![receipt]).await?;
        Ok(files)
    }

    /// For private transfer staging only. Keep the files private until
    /// [`Self::publish_bundles`] succeeds, and discard them on failure.
    pub async fn stage_bundle_files(
        &self,
        space: SpaceId,
        after: Seq,
        max_len: usize,
        max_items: usize,
        include_outbox: bool,
    ) -> Result<(Vec<Vec<u8>>, BundleHandoff)> {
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
    /// seam; no unsigned sequence field can establish the new cursor. For stored
    /// introductions supply the binding returned by [`Self::export_portable_welcome_bundle`]
    /// over the invitee's confidential channel, not the original network Welcome.
    pub async fn import_bundle_with_welcomes(
        &self,
        bytes: Vec<u8>,
        welcomes: Vec<crate::Welcome>,
    ) -> Result<BundleImport> {
        self.import_via(bytes, welcomes, None).await
    }

    async fn import_via(
        &self,
        bytes: Vec<u8>,
        welcomes: Vec<crate::Welcome>,
        client: Option<&crate::BrokerClient>,
    ) -> Result<BundleImport> {
        if welcomes.len() > 64
            || welcomes
                .iter()
                .any(|w| w.welcome.len() > rtk_proto::MAX_FRAME_LEN)
        {
            return Err(Outcome::Overloaded.into());
        }
        let (items, id, freshness, bundle_space, certificate) = self
            .run(move |ctx| {
                let settings = ctx.operational()?;
                BundleImport::check_limits(&settings, bytes.len() as u64, 0)?;
                let Opened {
                    bundle,
                    id,
                    freshness,
                    certificate,
                } = open(ctx, &bytes)?;
                BundleImport::check_limits(
                    &settings,
                    bytes.len() as u64,
                    bundle.items().len() as u64,
                )?;
                let space = bundle.manifest().space;
                Ok((bundle.into_items(), id, freshness, space, certificate))
            })
            .await?;
        let mut report = Vec::with_capacity(items.len());
        let welcomes = std::sync::Arc::new(welcomes);
        for (index, item) in items.into_iter().enumerate() {
            if let Some(client) = client
                && let BundleItem::SignedOutbound(_) | BundleItem::SignedCommit(_) = &item
            {
                let key = progress_key(&id, index);
                let outcome = client
                    .relay(key, bundle_space, certificate.clone(), item)
                    .await
                    .err()
                    .map(|e| e.outcome());
                report.push(ImportedItem {
                    index,
                    outcome,
                    waiting_for: None,
                    history: false,
                });
                rtk_env::failpoint!("import.after_item")?;
                continue;
            }
            let freshness = freshness.clone();
            let welcomes = welcomes.clone();
            let progress = self
                .run_changed(move |ctx| {
                    let key = progress_key(&id, index);
                    if let Some(mut progress) =
                        ctx.tx.get::<Progress>(kind::IMPORT_PROGRESS, &key)?
                        && progress.retained(ctx, &item)?
                    {
                        // Older imports marked expired items complete without taking
                        // their header. Repair a missing position on replay, even if
                        // the clock or policy has since changed.
                        if progress.outcome == Some(Outcome::ExpiredUndelivered)
                            && let BundleItem::Sequenced(mut deliver) = item
                            && deliver.annotation.statement.space == bundle_space
                            && let Some(record) = space::find(ctx.tx, bundle_space)?
                            && deliver.annotation.statement.seq > record.cursor
                        {
                            if deliver.header.statement.op_class != rtk_types::OpClass::Membership {
                                deliver.mls.clear();
                            }
                            receive::take(
                                ctx,
                                receive::Sequenced::Delivery {
                                    deliver: Box::new(deliver),
                                    freshness,
                                    bundled: true,
                                    join: None,
                                },
                            )?;
                        }
                        return Ok(progress);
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
                    let mut progress = Progress {
                        outcome,
                        ..Default::default()
                    };
                    if !progress.retained(ctx, &item)? {
                        return Ok(progress);
                    }
                    if matches!(
                        item,
                        BundleItem::BrokerNotice(_)
                            | BundleItem::Welcome { .. }
                            | BundleItem::SealedWelcome { .. }
                            | BundleItem::Secret(_)
                    ) && matches!(
                        progress.outcome,
                        Some(Outcome::PolicyInputStale | Outcome::OfflineStale)
                    ) {
                        return Ok(progress);
                    }
                    progress.history =
                        progress.outcome.is_none() && restricted(ctx, &item, freshness.as_ref())?;
                    ctx.tx.put(kind::IMPORT_PROGRESS, &key, &progress)?;
                    Ok(progress)
                })
                .await?;
            rtk_env::failpoint!("import.after_item")?;
            report.push(ImportedItem {
                index,
                outcome: progress.outcome,
                waiting_for: progress.waiting_for.map(|seq| (bundle_space, seq)),
                history: progress.history,
            });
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
            let released = release_synchronized(ctx)?;
            if released == 0 && ctx.tx.any_with_prefix(OFFLINE, &[])? {
                return Err(Outcome::OfflineStale.into());
            }
            Ok(released)
        })
        .await
    }
}

// Some validated messages have no inbox row. Keep the warning on the message
// and visit only these rows when the endpoint receives authoritative heads.
pub(crate) const OFFLINE: &str = "offline-stale";

pub(crate) fn offline_stale(
    tx: &crate::store::Tx<'_>,
    message: rtk_types::MessageRef,
) -> Result<bool> {
    Ok(tx.get::<rtk_types::MessageRef>(
        OFFLINE,
        &crate::store::seq_key(message.space, message.seq),
    )? == Some(message))
}

pub(crate) fn synchronized(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    Ok(FreshnessStamp::missing(&high_water(ctx, space)?).is_empty())
}

pub(crate) fn release_synchronized(ctx: &Ctx<'_>) -> Result<usize> {
    let mut released = 0;
    let mut last = None;
    for (key, message) in ctx.tx.scan::<rtk_types::MessageRef>(OFFLINE, &[])? {
        if last.is_none_or(|(space, _)| space != message.space) {
            last = Some((message.space, synchronized(ctx, message.space)?));
        }
        if !matches!(last, Some((_, true))) {
            continue;
        }
        if let Some(mut entry) = dispatch::inbox_entry(ctx.tx, message)?
            && entry.message == message
            && entry.state == InboxState::Held(Outcome::OfflineStale)
        {
            entry.state = InboxState::InboxOnly;
            dispatch::store_entry(ctx.tx, &entry)?;
        }
        ctx.tx.delete(OFFLINE, &key)?;
        released += 1;
    }
    Ok(released)
}

impl Endpoint {
    /// Export an HPKE-encrypted Welcome in the standard bundle format. Carry the returned
    /// file together with the original `Welcome` binding into `import_bundle_with_welcomes`.
    /// Only inline introductions work with that binding. For larger rosters use
    /// [`Self::export_portable_welcome_bundle`].
    pub async fn export_welcome_bundle(
        &self,
        welcome: crate::Welcome,
        invitee_device: rtk_types::DeviceId,
    ) -> Result<Vec<u8>> {
        if welcome.stored.is_some() {
            return Err(Outcome::PolicyInputStale.into());
        }
        Ok(self
            .export_portable_welcome_bundle(welcome, invitee_device)
            .await?
            .0)
    }

    /// Export the signed file and its complete offline binding (§5.1). Only the
    /// file may travel by courier. Send the second value, including member cards,
    /// confidentially to the invitee for [`Self::import_bundle_with_welcomes`].
    /// Missing or expired card snapshots require fresh introductions.
    pub async fn export_portable_welcome_bundle(
        &self,
        welcome: crate::Welcome,
        invitee_device: rtk_types::DeviceId,
    ) -> Result<(Vec<u8>, crate::Welcome)> {
        self.run(move |ctx| {
            let space = welcome.invitation.statement.space;
            let invitee = welcome.invitation.statement.invitee;
            if !crate::facts::has_device(ctx.tx, invitee, invitee_device)? {
                return Err(Outcome::NotAdmitted.into());
            }
            let binding = crate::identity_card::portable(ctx, welcome)?;
            let file = Bundle::seal(
                ctx.inner.keys().signing(),
                ctx.inner.device,
                space,
                stamp(ctx, space)?,
                1,
                1,
                vec![BundleItem::Welcome {
                    space,
                    invitee: invitee_device,
                    mls: binding.welcome.clone(),
                }],
            )?
            .proving_exporter(exporter_proof(ctx)?)
            .encode()?;
            Ok((file, binding))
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

/// What a courier gives the sequencer for the member that signed it.
enum Relayed {
    Send(rtk_broker::wire::RelayedSend),
    Commit(rtk_broker::wire::RelayedCommit),
}

impl crate::BrokerClient {
    /// Import locally and carry the exporter's signed sends to the sequencer (§5.1).
    pub async fn import_bundle(&self, bytes: Vec<u8>) -> Result<BundleImport> {
        self.endpoint
            .import_via(bytes, Vec::new(), Some(self))
            .await
    }

    /// Bring what the exporter signed for the sequencer there, unless this bundle's import did before.
    async fn relay(
        &self,
        key: Vec<u8>,
        space: SpaceId,
        certificate: Option<DeviceProof>,
        item: BundleItem,
    ) -> Result<()> {
        let certificate = certificate.ok_or(Outcome::NotAdmitted)?;
        let exporter = certificate.statement.device;
        let progress = key.clone();
        let relayed = self
            .endpoint
            .run(move |ctx| {
                if ctx
                    .tx
                    .get::<Progress>(kind::IMPORT_PROGRESS, &progress)?
                    .is_some_and(|p| p.outcome.is_none())
                {
                    return Ok(None);
                }
                let principal = certificate.statement.principal;
                let facts = facts::load(ctx.tx, principal)?.ok_or(Outcome::PolicyInputStale)?;
                let credential = facts.credential;
                Ok(Some(match item {
                    BundleItem::SignedCommit(bytes) => {
                        let relayed = rtk_broker::wire::RelayedCommit {
                            commit: rtk_codec::from_slice(&bytes)?,
                            certificate,
                            credential,
                        };
                        let header = relayed.commit.statement.header.clone();
                        (header, Relayed::Commit(relayed))
                    }
                    BundleItem::SignedOutbound(mut message) => {
                        let header = message.statement.header.clone();
                        uncover(ctx, &header, &mut message.statement.mls)?;
                        let relayed = rtk_broker::wire::RelayedSend {
                            message,
                            certificate,
                            credential,
                        };
                        (header, Relayed::Send(relayed))
                    }
                    _ => return Err(Outcome::Malformed.into()),
                }))
            })
            .await?;
        let Some((header, relayed)) = relayed else {
            return Ok(());
        };
        if header.statement.sender_device != exporter || header.statement.space != space {
            return Err(Outcome::HeaderMismatch.into());
        }
        let digest = header.digest()?;
        note!(
            Info,
            Step::Delivery,
            "something carried for another member goes to the sequencer",
            space,
            device = exporter
        );
        let limit = std::time::Duration::from_secs(10);
        let accepted: rtk_proto::SendAccepted = match &relayed {
            Relayed::Send(send) => self.request(send, limit).await?,
            Relayed::Commit(commit) => self.request(commit, limit).await?,
        };
        let (reference, receipt) = self
            .endpoint
            .run(move |ctx| {
                // A former server may have sequenced it, and nobody here learned of it.
                let item = crate::sequencer::verify_item(ctx, &accepted.annotation)?;
                let server = crate::sequencer::key(ctx, space)?;
                let receipt = accepted.receipt.verify(&server)?;
                Ok((item.message_ref(), receipt.clone()))
            })
            .await?;
        if reference.space != space
            || reference.header_digest != digest
            || receipt.kind() != rtk_proto::ReceiptKind::AcceptedByBroker
            || receipt.subject() != &rtk_proto::ReceiptSubject::Message(reference)
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        // A crash before this write is covered by the sequencer's sender-scoped deduplication.
        self.endpoint
            .run_changed(move |ctx| {
                ctx.tx
                    .put(kind::IMPORT_PROGRESS, &key, &Progress::default())
            })
            .await
    }
}
