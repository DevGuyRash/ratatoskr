//! The archive of a space whose history policy is `archive` (PRD §7.3, §7.9; spec 05 E-7.3,
//! E-7.9-10–14).
//!
//! Every device of a declared custodian archives what the space sequences, on its own: each
//! eligible message under a key of its own, wrapped under that device's archive-epoch key.
//! Eligibility is decided on the classes the message was sent with, never on a later policy. A
//! member that joined later asks a custodian for what came before it; the custodian answers over
//! the space, sealed to a key only that member's device holds, and the member checks every
//! message against its author's and the broker's own signatures before it keeps it the same way.
//!
//! A burn, a lapsed ceiling or a policy that shortens one deletes the wrapped key at once. The
//! next rotation re-wraps the surviving keys and destroys the old epoch key, so earlier copies of
//! this device's wrapped keys open nothing. Copies other devices hold rotate with those devices.
use crate::archive::{self, ArchiveId, ArchivePlan, ArchivedCiphertext, ENTRY, EPOCH, ERASED};
use crate::endpoint::Ctx;
use crate::receive::{self, MessageRecord, MessageStatus, verdict};
use crate::space::{self, SpaceRecord, SpaceState};
use crate::store::{kind, seq_key};
use crate::{Compose, Endpoint, PrincipalFacts, Result, SdkError};
use rtk_crypto::{AeadKey, HpkeEnvelope, X25519Public};
use rtk_mls::HistoryPolicy;
use rtk_proto::{
    Audience, ControlPayload, DisclosurePath, Payload, RecipientClass, SignedAnnotation,
    SignedHeader,
};
use rtk_types::{
    DeviceId, DurationMs, Generation, HasOutcome, Kind, MessageRef, Outcome, PrincipalId,
    RequestId, Seq, SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub(crate) const REQUEST_CONTROL: &str = "rtk-sdk.archive-request";
pub(crate) const PAGE_CONTROL: &str = "rtk-sdk.archive-page";
const PAGE_INFO: &[u8] = b"ratatoskr.archive-page";
const STATE: &str = "space-archive";
const FETCH: &str = "space-archive-fetch";
const ASKED: &str = "space-archive-asked";
/// Messages one pass archives in one transaction.
const STEP: usize = 128;
/// What one page carries, so its message stays well under the broker's frame.
const PAGE_ITEMS: usize = 64;
const PAGE_BYTES: usize = 256 * 1024;
/// How often lapsed entries are swept; a read never shows one in between.
const SWEEP: DurationMs = DurationMs::from_hours(1);
/// How soon an epoch that lost an entry rotates.
const ROTATE: DurationMs = DurationMs::from_days(1);
/// How long a custodian has to answer before another is asked; each further round doubles it.
const ANSWER: DurationMs = DurationMs::from_mins(10);
const ANSWER_MAX: DurationMs = DurationMs::from_days(1);

#[derive(Clone, Debug, Serialize, Deserialize)]
struct State {
    /// The space is archived through this position.
    through: Seq,
    /// The policy generation every entry was last checked against.
    checked: Generation,
    swept: Timestamp,
    rotated: Timestamp,
}

/// A member's retrieval of what was archived before it joined. Its receiving key is the row's
/// secret and goes with it.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Fetch {
    request: RequestId,
    custodian: PrincipalId,
    after: Seq,
    asked: Timestamp,
    attempts: u32,
    done: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ArchiveRequest {
    request: RequestId,
    custodian: PrincipalId,
    key: X25519Public,
    after: Seq,
}
/// A request this custodian has not answered yet.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Asked {
    device: DeviceId,
    principal: PrincipalId,
    ask: ArchiveRequest,
}
#[derive(Serialize, Deserialize)]
struct PageControl {
    request: RequestId,
    sealed: HpkeEnvelope,
}
#[derive(Serialize, Deserialize)]
struct Page {
    messages: Vec<PageMessage>,
    /// The authors' authenticated facts, for a member that never met them.
    authors: Vec<PrincipalFacts>,
    /// Where the next page starts, while there is one.
    next: Option<Seq>,
}
#[derive(Serialize, Deserialize)]
struct PageMessage {
    header: SignedHeader,
    annotation: SignedAnnotation,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}

/// An archived message as this endpoint may show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchivedMessage {
    pub message: MessageRef,
    pub sender: PrincipalId,
    pub thread: ThreadId,
    pub kind: Kind,
    pub at: Timestamp,
    pub body: crate::SealedBodyView,
}
/// This endpoint's archive of a space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceArchive {
    pub custodians: Vec<PrincipalId>,
    pub retention: DurationMs,
    /// Whether this endpoint's principal is a declared custodian.
    pub custodian: bool,
    /// Its archive epoch, once it holds one.
    pub epoch: Option<u64>,
    /// Whether what was archived before it joined has all arrived.
    pub complete: bool,
}

/// The archive one space has at every device that keeps it.
fn archive_id(space: SpaceId) -> Result<ArchiveId> {
    let digest = rtk_proto::tagged_digest("ratatoskr.sdk.space-archive", &space)?;
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(ArchiveId(id))
}

fn policy(record: &SpaceRecord) -> Option<(Vec<PrincipalId>, DurationMs)> {
    match &record.group.history {
        HistoryPolicy::Archive {
            custodians,
            retention,
        } => Some((custodians.iter().copied().collect(), *retention)),
        _ => None,
    }
}

/// Content a member reads. Sealed controls, receipts and what waits in an airlock are not
/// history, and what was addressed to some members is not history of the others.
fn is_history(header: &rtk_proto::PublicHeader) -> bool {
    header.audience == Audience::ThreadSubscribers
        && !matches!(
            header.kind,
            Kind::Control
                | Kind::Receipt
                | Kind::Interrupt
                | Kind::Introduction
                | Kind::JoinRequest
                | Kind::Secret
        )
}

/// This device's epoch key for the space, made on first use.
fn epoch_key(ctx: &mut Ctx<'_>, record: &SpaceRecord, retention: DurationMs) -> Result<AeadKey> {
    let archive = archive_id(record.space)?;
    if ctx.tx.exists(EPOCH, &archive.0)? {
        return archive::epoch_key(ctx.tx, archive);
    }
    let key = AeadKey::generate(ctx.rng);
    put_epoch(ctx, record.space, archive, retention, 1, &key)?;
    Ok(key)
}
fn put_epoch(
    ctx: &Ctx<'_>,
    space: SpaceId,
    archive: ArchiveId,
    retention: DurationMs,
    epoch: u64,
    key: &AeadKey,
) -> Result<()> {
    ctx.tx.put_with_secret(
        EPOCH,
        &archive.0,
        &(
            epoch,
            ArchivePlan {
                archive,
                space,
                sources: Vec::new(),
                retention,
                custodians: Vec::new(),
            },
        ),
        Some(key.expose_secret()),
    )
}
fn epoch_number(ctx: &Ctx<'_>, archive: ArchiveId) -> Result<Option<u64>> {
    Ok(ctx
        .tx
        .get::<(u64, ArchivePlan)>(EPOCH, &archive.0)?
        .map(|(epoch, _)| epoch))
}

fn erase(ctx: &Ctx<'_>, archive: ArchiveId, at: &[u8]) -> Result<()> {
    ctx.tx.delete(ENTRY, at)?;
    archive::erase_mark(ctx.tx, archive, at)
}

/// Walk this device's entries after `from`, a page at a time.
fn each_entry(
    ctx: &mut Ctx<'_>,
    archive: ArchiveId,
    from: Option<Vec<u8>>,
    mut visit: impl FnMut(&mut Ctx<'_>, &[u8], ArchivedCiphertext) -> Result<bool>,
) -> Result<()> {
    let mut after = from;
    loop {
        let page: Vec<(Vec<u8>, ArchivedCiphertext)> =
            ctx.tx
                .scan_after(ENTRY, &archive.0, after.as_deref(), PAGE_ITEMS)?;
        if page.is_empty() {
            return Ok(());
        }
        for (at, entry) in page {
            if !visit(ctx, &at, entry)? {
                return Ok(());
            }
            after = Some(at);
        }
    }
}

/// The key just before an entry at `after`, for a walk that starts behind it.
fn entry_after(archive: ArchiveId, space: SpaceId, after: Seq) -> Vec<u8> {
    [archive.0.to_vec(), seq_key(space, after)].concat()
}

/// Archive what the space sequenced since the last pass.
fn archive_new(ctx: &mut Ctx<'_>, record: &SpaceRecord, retention: DurationMs) -> Result<bool> {
    let space = record.space;
    let archive = archive_id(space)?;
    let held: Option<State> = ctx.tx.get(STATE, space.as_bytes())?;
    let started = held.is_none();
    let mut state = match held {
        Some(state) => state,
        None => {
            // The space reads in its ledger who archives it before anything is archived (§7.10).
            crate::derivation::disclose_locally(
                ctx,
                crate::derivation::LocalDisclosure {
                    space,
                    path: DisclosurePath::Archive,
                    recipient_class: RecipientClass::Custodian,
                    host_operated: false,
                    expiry: None,
                    operation: "archive",
                },
                &retention,
                &archive,
            )?;
            State {
                through: Seq(0),
                checked: record.policy.generation,
                swept: ctx.now,
                rotated: ctx.now,
            }
        }
    };
    if state.through >= record.cursor {
        return Ok(false);
    }
    let epoch = epoch_key(ctx, record, retention)?;
    let page: Vec<(Vec<u8>, MessageRecord)> = ctx.tx.scan_after(
        kind::MESSAGE,
        space.as_bytes(),
        Some(&seq_key(space, state.through)),
        STEP,
    )?;
    let full = page.len() == STEP;
    for (_, held) in page {
        let reference = held.reference();
        if reference.seq > record.cursor {
            break;
        }
        state.through = reference.seq;
        let header = &held.header.statement;
        let expires = held
            .annotation
            .statement
            .delivered_at
            .saturating_add(retention);
        if !matches!(held.status, MessageStatus::Validated | MessageStatus::Own)
            || !is_history(header)
            || !record.group.history.archive_allowed(header)
            || expires <= ctx.now
            || crate::dispatch::retention_gate(ctx, reference)?.is_err()
        {
            continue;
        }
        let (bytes, _) = receive::held_opened(ctx.tx, &held)?;
        archive::keep(
            ctx,
            archive,
            &epoch,
            held.header,
            held.annotation,
            expires,
            &bytes,
        )?;
    }
    if !full {
        state.through = state.through.max(record.cursor);
    }
    ctx.tx.put(STATE, space.as_bytes(), &state)?;
    Ok(started)
}

/// Delete what may no longer be kept, and rotate the epoch that lost an entry a day ago or more.
fn sweep(ctx: &mut Ctx<'_>, record: &SpaceRecord, retention: DurationMs) -> Result<bool> {
    let space = record.space;
    let archive = archive_id(space)?;
    let Some(epoch) = epoch_number(ctx, archive)? else {
        return Ok(false);
    };
    let mut state = ctx
        .tx
        .get::<State>(STATE, space.as_bytes())?
        .unwrap_or(State {
            through: Seq(0),
            checked: Generation(0),
            swept: Timestamp::from_millis(0),
            rotated: ctx.now,
        });
    let policy_changed = state.checked != record.policy.generation;
    let sweep_due = policy_changed || ctx.now.saturating_since(state.swept) >= SWEEP;
    let rotation_due = ctx.now.saturating_since(state.rotated) >= ROTATE;
    if !sweep_due && !rotation_due {
        return Ok(false);
    }
    if sweep_due {
        each_entry(ctx, archive, None, |ctx, at, entry| {
            let header = &entry.header.statement;
            let shortened = crate::space_management::message_envelope(ctx.tx, record, header)?
                .retention
                .ceiling()
                .is_some_and(|ceiling| ceiling < retention);
            if entry.expires <= ctx.now || shortened {
                erase(ctx, archive, at)?;
            }
            Ok(true)
        })?;
        state.checked = record.policy.generation;
        state.swept = ctx.now;
    }
    if rotation_due {
        let mut after = None;
        let mut lost = false;
        while !lost {
            let page: Vec<(Vec<u8>, u64)> =
                ctx.tx
                    .scan_after(ERASED, &archive.0, after.as_deref(), PAGE_ITEMS)?;
            let Some((last, _)) = page.last() else { break };
            after = Some(last.clone());
            lost = page.iter().any(|(_, erased)| *erased == epoch);
        }
        if lost {
            rotate(ctx, space, archive, retention)?;
        }
        state.rotated = ctx.now;
    }
    ctx.tx.put(STATE, space.as_bytes(), &state)?;
    Ok(false)
}

/// Re-wrap the surviving message keys under a fresh epoch key; the old one is overwritten in the
/// same transaction (§7.9).
fn rotate(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    archive: ArchiveId,
    retention: DurationMs,
) -> Result<u64> {
    let epoch = epoch_number(ctx, archive)?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?
        .checked_add(1)
        .ok_or_else(|| crate::store::corrupt("archive epoch"))?;
    let old = archive::epoch_key(ctx.tx, archive)?;
    let new = AeadKey::generate(ctx.rng);
    each_entry(ctx, archive, None, |ctx, at, mut entry| {
        archive::rewrap(ctx, archive, &old, &new, at, &mut entry)?;
        Ok(true)
    })?;
    put_epoch(ctx, space, archive, retention, epoch, &new)?;
    // A snapshot from before the rotation holds the old key: it is detected at startup.
    ctx.next_generation()?;
    Ok(epoch)
}

/// Answer the members that asked this custodian, one page each.
fn answer(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<bool> {
    let space = record.space;
    let asked: Vec<(Vec<u8>, Asked)> = ctx.tx.scan(ASKED, space.as_bytes())?;
    if asked.is_empty() {
        return Ok(false);
    }
    // A burn this endpoint has not heard of yet must not be answered with its content (§8.5).
    crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
    let archive = archive_id(space)?;
    let roster = space::roster(ctx, space)?;
    for (at, asked) in asked {
        ctx.tx.delete(ASKED, &at)?;
        let member = roster
            .iter()
            .any(|m| m.device == asked.device && m.principal == asked.principal);
        if !member || !record.policy.holds(asked.principal, "read") {
            continue;
        }
        let page = build_page(ctx, space, archive, asked.ask.after)?;
        let aad = page_aad(space, asked.ask.request, asked.device)?;
        let sealed = rtk_crypto::hpke_seal(
            &asked.ask.key,
            PAGE_INFO,
            &aad,
            &Zeroizing::new(rtk_codec::to_vec(&page)?),
        )?;
        control(
            ctx,
            record,
            asked.principal,
            PAGE_CONTROL,
            &PageControl {
                request: asked.ask.request,
                sealed,
            },
        )?;
    }
    Ok(true)
}

fn build_page(ctx: &mut Ctx<'_>, space: SpaceId, archive: ArchiveId, after: Seq) -> Result<Page> {
    let mut page = Page {
        messages: Vec::new(),
        authors: Vec::new(),
        next: None,
    };
    if epoch_number(ctx, archive)?.is_none() {
        return Ok(page);
    }
    let epoch = archive::epoch_key(ctx.tx, archive)?;
    let mut authors = BTreeMap::new();
    let (mut size, mut last) = (0usize, after);
    each_entry(
        ctx,
        archive,
        Some(entry_after(archive, space, after)),
        |ctx, _, entry| {
            let source = entry.annotation.statement.message_ref();
            if entry.expires <= ctx.now
                || crate::facts::burn_notice(ctx.tx, space, source.seq)?.is_some()
            {
                last = source.seq;
                return Ok(true);
            }
            let body = archive::entry_bytes(archive, &epoch, &entry)?.to_vec();
            if !page.messages.is_empty()
                && (page.messages.len() == PAGE_ITEMS || size + body.len() > PAGE_BYTES)
            {
                page.next = Some(last);
                return Ok(false);
            }
            size += body.len();
            last = source.seq;
            let device = entry.header.statement.sender_device;
            if let Some(author) = crate::facts::principal_of(ctx.tx, device)?
                && let std::collections::btree_map::Entry::Vacant(slot) = authors.entry(author)
                && let Some(mut facts) = crate::facts::load(ctx.tx, author)?
            {
                // The signatures need the device chain; a lookup proves nothing about the past.
                facts.kt.clear();
                slot.insert(facts);
            }
            page.messages.push(PageMessage {
                header: entry.header,
                annotation: entry.annotation,
                body,
            });
            Ok(true)
        },
    )?;
    page.authors = authors.into_values().collect();
    Ok(page)
}

fn page_aad(space: SpaceId, request: RequestId, device: DeviceId) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&(space, request, device))?)
}

fn control<T: Serialize>(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    to: PrincipalId,
    name: &str,
    body: &T,
) -> Result<()> {
    let mut compose = Compose::new(
        record.space,
        record.main_thread,
        Payload::Control(ControlPayload::Domain {
            name: name.into(),
            body: rtk_codec::to_vec(body)?,
        }),
    );
    compose.audience = Audience::Principals([to].into());
    crate::outbox::queue(ctx, compose).map(|_| ())
}

/// Ask a custodian for what was archived before this device joined, or ask the next one when the
/// last did not answer.
fn fetch(ctx: &mut Ctx<'_>, record: &SpaceRecord, custodians: &[PrincipalId]) -> Result<bool> {
    let space = record.space;
    let me = ctx.principal()?;
    let others: Vec<PrincipalId> = custodians.iter().copied().filter(|c| *c != me).collect();
    let held: Option<Fetch> = ctx.tx.get(FETCH, space.as_bytes())?;
    if others.is_empty()
        || record.joined_at <= Seq(1)
        || !record.policy.holds(me, "read")
        || held.as_ref().is_some_and(|fetch| fetch.done)
    {
        return Ok(false);
    }
    let (custodian, after, attempts, seed) = match held {
        None => (others[0], Seq(0), 0, Zeroizing::new(ctx.random())),
        Some(fetch) => {
            let wait = ANSWER
                .as_millis()
                .saturating_mul(1 << fetch.attempts.saturating_sub(1).min(16))
                .min(ANSWER_MAX.as_millis());
            if ctx.now.saturating_since(fetch.asked).as_millis() < wait {
                return Ok(false);
            }
            let next = others
                .iter()
                .position(|c| *c == fetch.custodian)
                .map_or(0, |at| (at + 1) % others.len());
            (
                others[next],
                fetch.after,
                fetch.attempts,
                fetch_seed(ctx, space)?,
            )
        }
    };
    ask(ctx, record, custodian, after, attempts + 1, &seed)?;
    Ok(true)
}
fn fetch_seed(ctx: &Ctx<'_>, space: SpaceId) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = ctx
        .tx
        .get_secret(FETCH, space.as_bytes())?
        .ok_or_else(|| crate::store::missing("archive receiving key"))?;
    crate::store::exact(&bytes, "archive receiving key").map(Zeroizing::new)
}
fn ask(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    custodian: PrincipalId,
    after: Seq,
    attempts: u32,
    seed: &Zeroizing<[u8; 32]>,
) -> Result<()> {
    let request = RequestId::from_bytes(ctx.random());
    ctx.tx.put_with_secret(
        FETCH,
        record.space.as_bytes(),
        &Fetch {
            request,
            custodian,
            after,
            asked: ctx.now,
            attempts,
            done: false,
        },
        Some(seed.as_slice()),
    )?;
    control(
        ctx,
        record,
        custodian,
        REQUEST_CONTROL,
        &ArchiveRequest {
            request,
            custodian,
            key: crate::keys::agreement_from_seed(seed).public_key(),
            after,
        },
    )
}

/// A member asked for the archive: a named custodian answers at its next pass.
pub(crate) fn receive_request(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    principal: PrincipalId,
    device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let ask: ArchiveRequest = rtk_codec::from_slice(bytes)?;
    let me = ctx.principal()?;
    if ask.custodian != me
        || principal == me && device == ctx.inner.device
        || !policy(record).is_some_and(|(custodians, _)| custodians.contains(&me))
    {
        return Ok(());
    }
    // One open request per device: a repeated one replaces it.
    let key = [record.space.as_bytes().as_slice(), device.as_bytes()].concat();
    ctx.tx.put(
        ASKED,
        &key,
        &Asked {
            device,
            principal,
            ask,
        },
    )
}

/// A custodian's page: keep what verifies, and ask for the next.
pub(crate) fn receive_page(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let space = record.space;
    let control: PageControl = rtk_codec::from_slice(bytes)?;
    let (Some(fetch), Some((_, retention))) = (
        ctx.tx.get::<Fetch>(FETCH, space.as_bytes())?,
        policy(record),
    ) else {
        return Ok(());
    };
    if fetch.done || fetch.request != control.request || fetch.custodian != sender {
        return Ok(());
    }
    let seed = fetch_seed(ctx, space)?;
    let aad = page_aad(space, fetch.request, ctx.inner.device)?;
    let page: Page = rtk_codec::from_slice(&rtk_crypto::hpke_open(
        &crate::keys::agreement_from_seed(&seed),
        PAGE_INFO,
        &aad,
        &control.sealed,
    )?)?;
    if page.messages.len() > PAGE_ITEMS || page.authors.len() > PAGE_ITEMS {
        return Err(Outcome::Malformed.into());
    }
    for facts in page.authors {
        // Facts already held may say more than the custodian's; only a stranger's are needed.
        if crate::facts::load(ctx.tx, facts.credential.statement.principal_id)?.is_none()
            && let Err(outcome) = verdict(crate::facts::record(
                ctx.tx,
                &ctx.inner.trust,
                ctx.now,
                facts,
            ))?
        {
            tracing::debug!(%outcome, "archived author not authenticated");
        }
    }
    let epoch = epoch_key(ctx, record, retention)?;
    for message in page.messages {
        let source = message.annotation.statement.message_ref();
        if let Err(outcome) = verdict(import(ctx, record, retention, &epoch, message))? {
            tracing::warn!(target: "rtk_sdk", seq = source.seq.0, %outcome, "archived message refused");
        }
    }
    match page.next {
        // Each page moves forward, or the custodian is not followed further.
        Some(next) if next > fetch.after => ask(ctx, record, sender, next, 1, &seed),
        _ => ctx.tx.put(
            FETCH,
            space.as_bytes(),
            &Fetch {
                done: true,
                ..fetch
            },
        ),
    }
}

fn import(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    retention: DurationMs,
    epoch: &AeadKey,
    message: PageMessage,
) -> Result<()> {
    let archive = archive_id(record.space)?;
    let source = message.annotation.statement.message_ref();
    let header = &message.header.statement;
    let expires = message
        .annotation
        .statement
        .delivered_at
        .saturating_add(retention);
    // The custodian is trusted for nothing it can be checked on: the same eligibility, and the
    // author's and the broker's own signatures over exactly this body.
    if source.space != record.space
        || source.seq >= record.joined_at
        || !is_history(header)
        || !record.group.history.archive_allowed(header)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let at = archive::entry_key(archive, source);
    if expires <= ctx.now
        || ctx.tx.exists(ENTRY, &at)?
        || ctx.tx.exists(ERASED, &at)?
        || crate::facts::burn_notice(ctx.tx, source.space, source.seq)?.is_some()
    {
        return Ok(());
    }
    let sender = crate::evidence::historical_signer(ctx, header.sender_device, &message.header)?;
    rtk_proto::UnvalidatedMessage::new(
        message.annotation.clone(),
        message.header.clone(),
        Vec::new(),
    )
    .open(
        &ctx.inner.trust.broker,
        &sender,
        &message.header.aad()?,
        &message.body,
    )?;
    archive::keep(
        ctx,
        archive,
        epoch,
        message.header,
        message.annotation,
        expires,
        &message.body,
    )
    .map(|_| ())
}

/// One transaction of a pass, so a fault in one step never undoes another. Each reports whether
/// it queued something to send.
#[derive(Clone, Copy)]
enum Step {
    Archive,
    Sweep,
    Answer,
    Fetch,
}

impl Endpoint {
    /// Take each archived space's next step once (§7.3, §7.9): as a custodian, archive what was
    /// sequenced and answer the members that asked; as a later member, ask for what came before;
    /// and at both, erase what may no longer be kept and rotate. One space's fault never stops
    /// the others; the first fault is returned after the pass.
    pub async fn maintain_archives(&self) -> Result<()> {
        let mut failure = None;
        let archived = self
            .run(|ctx| {
                Ok(space::all(ctx.tx)?
                    .into_iter()
                    .filter(|record| record.state == SpaceState::Active && policy(record).is_some())
                    .map(|record| record.space)
                    .collect::<Vec<_>>())
            })
            .await?;
        for space in archived {
            for step in [Step::Archive, Step::Sweep, Step::Answer, Step::Fetch] {
                let result = self
                    .run(move |ctx| {
                        let record = space::load(ctx.tx, space)?;
                        let Some((custodians, retention)) = policy(&record) else {
                            return Ok(false);
                        };
                        let custodian = custodians.contains(&ctx.principal()?);
                        match step {
                            _ if record.state != SpaceState::Active => Ok(false),
                            Step::Archive if custodian => archive_new(ctx, &record, retention),
                            Step::Sweep => sweep(ctx, &record, retention),
                            Step::Answer if custodian => answer(ctx, &record),
                            Step::Fetch => fetch(ctx, &record, &custodians),
                            Step::Archive | Step::Answer => Ok(false),
                        }
                    })
                    .await;
                match result {
                    Ok(true) => self.notify(),
                    Ok(false) => {}
                    Err(error) => {
                        tracing::debug!(%space, outcome = %error.outcome(), "archive step deferred");
                        failure.get_or_insert(error);
                    }
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// Rotate this device's archive epoch now: the surviving keys are re-wrapped and the old
    /// epoch key is destroyed. Returns the new epoch. Other devices' copies rotate with them.
    pub async fn rotate_space_archive(&self, space: SpaceId) -> Result<u64> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let (_, retention) = policy(&record).ok_or(SdkError::Outcome(Outcome::NotFound))?;
            rotate(ctx, space, archive_id(space)?, retention)
        })
        .await
    }

    /// Where this endpoint's archive of `space` stands; `not-found` for a space without one.
    pub async fn space_archive(&self, space: SpaceId) -> Result<SpaceArchive> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let (custodians, retention) =
                policy(&record).ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let me = ctx.principal()?;
            let done = ctx
                .tx
                .get::<Fetch>(FETCH, space.as_bytes())?
                .is_some_and(|fetch| fetch.done);
            Ok(SpaceArchive {
                custodian: custodians.contains(&me),
                epoch: epoch_number(ctx, archive_id(space)?)?,
                complete: done
                    || record.joined_at <= Seq(1)
                    || custodians.iter().all(|custodian| *custodian == me),
                custodians,
                retention,
            })
        })
        .await
    }

    /// The archived messages of `space` after a position, in sequence order.
    pub async fn archived_messages(
        &self,
        space: SpaceId,
        after: Seq,
        limit: usize,
    ) -> Result<Vec<ArchivedMessage>> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            if policy(&record).is_none() {
                return Err(Outcome::NotFound.into());
            }
            if !record.policy.holds(ctx.principal()?, "read") {
                return Err(Outcome::PolicyDenied.into());
            }
            let archive = archive_id(space)?;
            let mut messages = Vec::new();
            if epoch_number(ctx, archive)?.is_none() {
                return Ok(messages);
            }
            let epoch = archive::epoch_key(ctx.tx, archive)?;
            let from = entry_after(archive, space, after);
            each_entry(ctx, archive, Some(from), |ctx, _, entry| {
                if messages.len() == limit {
                    return Ok(false);
                }
                let message = entry.annotation.statement.message_ref();
                if entry.expires <= ctx.now
                    || crate::facts::burn_notice(ctx.tx, space, message.seq)?.is_some()
                {
                    return Ok(true);
                }
                let header = &entry.header.statement;
                let bytes = archive::entry_bytes(archive, &epoch, &entry)?;
                let body = crate::store::stored_body(&bytes)?;
                messages.push(ArchivedMessage {
                    message,
                    sender: crate::facts::principal_of(ctx.tx, header.sender_device)?
                        .ok_or_else(|| crate::store::missing("archived author"))?,
                    thread: header.thread,
                    kind: header.kind.clone(),
                    at: entry.annotation.statement.delivered_at,
                    body: crate::SealedBodyView::of(&body, None, None),
                });
                Ok(true)
            })?;
            Ok(messages)
        })
        .await
    }
}
