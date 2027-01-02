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
//! A member may say it holds everything the archive has only when it knows what there is to hold,
//! and that nobody has more. The checkpoint in its Welcome tells it the first: the signed head of
//! every sender's chain says how many messages that sender had sent. A page accounts for each of
//! them, with the message or with the statement that none is archived there (a control, a burn
//! class, one erased since). What is not accounted for stays owed: a custodian that joined late
//! or holds only a part says so by it, and one that withholds a message has to deny in its answer
//! that there is one. The second takes every custodian device that was there: the archive is
//! complete once each has answered, and what is owed then is in nobody's archive. An answer names
//! the custodians its author was itself still waiting for, so one that leaves before it answered
//! a member is made up for by those it did answer. A restored device is owed what was sent while
//! it was away in the same way.
//!
//! A burn, a lapsed ceiling or a policy that shortens one deletes the wrapped key at once. The
//! next rotation re-wraps the surviving keys and destroys the old epoch key, so earlier copies of
//! this device's wrapped keys open nothing. Copies other devices hold rotate with those devices.
use crate::DelegateAttribution;
use crate::archive::{self, ArchiveId, ArchivePlan, ArchivedCiphertext, ENTRY, EPOCH, ERASED};
use crate::endpoint::Ctx;
use crate::receive::{self, MessageRecord, MessageStatus, verdict};
use crate::space::{self, SpaceRecord, SpaceState};
use crate::store::{kind, seq_key};
use crate::{Compose, Endpoint, PrincipalFacts, Result, SdkError};
use rtk_crypto::{AeadKey, HpkeEnvelope, X25519Public};
use rtk_mls::HistoryPolicy;
use rtk_proto::{
    Audience, ControlPayload, DisclosurePath, Payload, RecipientClass, SealedBody, Signed,
    SignedAnnotation, SignedHeader,
};
use rtk_types::{
    DeviceId, DurationMs, Generation, HasOutcome, Kind, MessageRef, Outcome, PrincipalId,
    RequestId, Seq, SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

pub(crate) const REQUEST_CONTROL: &str = "rtk-sdk.archive-request";
pub(crate) const PAGE_CONTROL: &str = "rtk-sdk.archive-page";
const PAGE_INFO: &[u8] = b"ratatoskr.archive-page";
const STATE: &str = "space-archive";
const FETCH: &str = "space-archive-fetch";
const ASKED: &str = "space-archive-asked";
/// Which position of which sender's chain each sequenced message of a space is.
const LOG: &str = "space-log";
/// Messages one pass archives in one transaction.
const STEP: usize = 128;
/// What one page carries, so its message stays well under the broker's frame.
const PAGE_ITEMS: usize = 64;
const PAGE_LOG: usize = 1024;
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
    /// Whether the space's ledger names this device's archive.
    disclosed: bool,
}

/// Chain positions by sender, as disjoint ascending ranges.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Positions(BTreeMap<DeviceId, Vec<(u64, u64)>>);
impl Positions {
    fn count(&self) -> u64 {
        let ranges = self.0.values().flatten();
        ranges.map(|(from, to)| to - from + 1).sum()
    }
    /// Add the positions `from..=to` of `sender`.
    fn insert(&mut self, sender: DeviceId, from: u64, to: u64) {
        let ranges = self.0.entry(sender).or_default();
        ranges.push((from, to));
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (from, to) in ranges.drain(..) {
            match merged.last_mut() {
                Some(last) if from <= last.1.saturating_add(1) => last.1 = last.1.max(to),
                _ => merged.push((from, to)),
            }
        }
        *ranges = merged;
    }
    /// Take one position out; whether it was there.
    fn remove(&mut self, sender: DeviceId, position: u64) -> bool {
        let Some(ranges) = self.0.get_mut(&sender) else {
            return false;
        };
        let Some(at) = ranges
            .iter()
            .position(|(from, to)| (*from..=*to).contains(&position))
        else {
            return false;
        };
        let (from, to) = ranges.remove(at);
        if position < to {
            ranges.insert(at, (position + 1, to));
        }
        if from < position {
            ranges.insert(at, (from, position - 1));
        }
        if ranges.is_empty() {
            self.0.remove(&sender);
        }
        true
    }
}

/// A member's retrieval of what the space sequenced while this device was not in it. Its
/// outstanding request alone has a receiving key in the row's secret column.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Fetch {
    /// Where that begins: the start of the space, or the last position before a restore.
    from: Seq,
    /// What no custodian has accounted for yet.
    owed: Positions,
    /// What the custodians say is not in the archive.
    omitted: Positions,
    /// The declared custodians, and the devices of theirs that were there when the retrieval
    /// began or that list last changed: one that joins later has nothing more. Each is asked,
    /// because only a second answer shows what a first withheld.
    declared: Vec<PrincipalId>,
    first: BTreeSet<DeviceId>,
    /// Who answered, with the custodian devices each was itself waiting for then.
    answered: BTreeMap<DeviceId, BTreeSet<DeviceId>>,
    ask: Option<Ask>,
}
/// The one request that is open.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Ask {
    request: RequestId,
    custodian: DeviceId,
    after: Seq,
    asked: Timestamp,
    attempts: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ArchiveRequest {
    request: RequestId,
    custodian: DeviceId,
    key: X25519Public,
    after: Seq,
}
/// A request this custodian has not answered yet.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Asked {
    device: DeviceId,
    principal: PrincipalId,
    /// Where it asked: the answer covers the log up to there.
    at: Seq,
    ask: ArchiveRequest,
}
#[derive(Serialize, Deserialize)]
struct PageControl {
    request: RequestId,
    sealed: HpkeEnvelope,
}
#[derive(Serialize, Deserialize)]
struct Page {
    /// Every message the custodian saw sequenced after the last page, in order.
    items: Vec<Item>,
    /// The authors' authenticated facts, for a member that never met them.
    authors: Vec<PrincipalFacts>,
    /// Where the next page starts, while there is one.
    next: Option<Seq>,
    /// The custodian devices this one still waits for an answer of itself.
    waiting: BTreeSet<DeviceId>,
}
#[derive(Serialize, Deserialize)]
struct Item {
    seq: Seq,
    sender: DeviceId,
    /// Its position in the sender's chain.
    position: u64,
    /// The message, or nothing where the archive has none.
    message: Option<PageMessage>,
}
#[derive(Serialize)]
struct PageMessage {
    header: SignedHeader,
    annotation: SignedAnnotation,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
    /// Its author's statement that a delegate wrote it (§12.5). Omitted where there is none, which
    /// keeps the encoding pages had before they could carry one.
    #[serde(skip_serializing_if = "Option::is_none")]
    attribution: Option<Signed<DelegateAttribution>>,
}
impl<'de> Deserialize<'de> for PageMessage {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            header: SignedHeader,
            annotation: SignedAnnotation,
            #[serde(with = "serde_bytes")]
            body: Vec<u8>,
            #[serde(default)]
            attribution: rtk_proto::compat::Newer<Option<Signed<DelegateAttribution>>>,
        }
        let fields: Fields = rtk_proto::compat::fields(deserializer)?;
        Ok(Self {
            header: fields.header,
            annotation: fields.annotation,
            body: fields.body,
            attribution: fields.attribution.0,
        })
    }
}

/// An archived message as this endpoint may show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchivedMessage {
    pub message: MessageRef,
    pub sender: PrincipalId,
    /// The sender's delegate that wrote it, where this endpoint knows of one (§12.5).
    pub on_behalf_of: Option<PrincipalId>,
    pub thread: ThreadId,
    pub kind: Kind,
    pub at: Timestamp,
    /// Whether the host could read it where it was sent (§6.2).
    pub host_readable: bool,
    pub body: crate::SealedBodyView,
}
/// This endpoint's archive of a space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceArchive {
    pub notices: Vec<String>,
    pub custodians: Vec<PrincipalId>,
    pub retention: DurationMs,
    /// Whether this endpoint's principal is a declared custodian.
    pub custodian: bool,
    /// Its archive epoch, once it holds one.
    pub epoch: Option<u64>,
    /// Whether this endpoint holds everything the archive has of the space: it is a member, and
    /// every custodian device that could have more has answered.
    pub complete: bool,
    /// How many messages sequenced while this device was not a member no custodian has accounted
    /// for. Once the archive is complete, they are in none.
    pub owed: u64,
    /// How many of them the custodians say are not archived: controls, messages with a burn class
    /// or for some members alone, and what was erased.
    pub omitted: u64,
    /// The custodians a device of which has not answered yet.
    pub unanswered: Vec<PrincipalId>,
}

/// The archive one space has at every device that keeps it.
fn archive_id(space: SpaceId) -> Result<ArchiveId> {
    let digest = rtk_proto::tagged_digest("ratatoskr.sdk.space-archive", &space)?;
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(ArchiveId(id))
}

/// An archive key lives on each declared custodian device. Only an
/// operated device identifies a third party that holds that key (§4.6).
pub(crate) fn operator<'a>(
    history: &HistoryPolicy,
    device: &'a rtk_proto::DeviceCertificate,
) -> Option<&'a rtk_types::OperatingParty> {
    if let HistoryPolicy::Archive { custodians, .. } = history
        && custodians.contains(&device.principal)
        && let rtk_types::KeyCustody::OperatedBy(party) = &device.key_custody
    {
        return Some(party);
    }
    None
}

pub(crate) const WARNING: &str = "An archive weakens forward secrecy. Later members can read archived messages. Past messages stay protected only if every recipient deletes the keys. After a compromise, an update or removal protects future messages only once the attacker loses device access.";

/// The warning shown before choosing an archive and when joining (§7.3).
pub fn archive_warning(history: &HistoryPolicy) -> Option<&'static str> {
    history.weaker_forward_secrecy().then_some(WARNING)
}

pub(crate) fn notices<'a>(
    history: &HistoryPolicy,
    roster: impl IntoIterator<Item = &'a rtk_proto::DeviceCertificate>,
) -> Vec<String> {
    let operators = roster
        .into_iter()
        .filter_map(|device| operator(history, device))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|party| format!("{party} can read archived content."));
    archive_warning(history)
        .map(str::to_owned)
        .into_iter()
        .chain(operators)
        .collect()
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

/// Closed periods end at the sequenced policy control (or its group commit).
/// A later ceiling can only restrict an earlier period. The open period
/// uses the live group policy. Default triggers apply to future sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Period {
    history: Option<DurationMs>,
    limit: Option<DurationMs>,
}
pub(crate) type Periods = BTreeMap<Seq, Period>;
const PERIODS: &str = "archive-periods";

pub(crate) fn periods(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<Periods> {
    Ok(tx.get(PERIODS, space.as_bytes())?.unwrap_or_default())
}

pub(crate) fn install(tx: &crate::store::Tx<'_>, space: SpaceId, periods: &Periods) -> Result<()> {
    tx.put(PERIODS, space.as_bytes(), periods)?;
    archive::restrict(tx, space, periods)
}

pub(crate) fn changed(
    record: &SpaceRecord,
    tx: &crate::store::Tx<'_>,
    seq: Seq,
    next: &space::SpacePolicy,
    history: &HistoryPolicy,
) -> Result<()> {
    let limit = next.retention_ceiling.filter(|&ceiling| {
        record
            .policy
            .retention_ceiling
            .is_none_or(|old| ceiling < old)
    });
    if limit.is_none() && history == &record.group.history {
        return Ok(());
    }
    let mut closed = periods(tx, record.space)?;
    if let Some(limit) = limit {
        for period in closed.values_mut() {
            period.limit = Some(period.limit.map_or(limit, |old| old.min(limit)));
        }
    }
    closed.insert(
        seq,
        Period {
            history: policy(record).map(|(_, retention)| retention),
            limit,
        },
    );
    install(tx, record.space, &closed)
}

pub(crate) fn permitted(periods: &Periods, seq: Seq, retention: DurationMs) -> bool {
    periods
        .range(seq..)
        .next()
        .and_then(|(_, p)| p.limit)
        .is_none_or(|limit| retention <= limit)
}

fn at_send(periods: &Periods, seq: Seq, current: DurationMs) -> Option<DurationMs> {
    let retention = periods
        .range(seq..)
        .next()
        .map_or(Some(current), |(_, p)| p.history)?;
    permitted(periods, seq, retention).then_some(retention)
}

/// Note a message the space sequenced, at its position in its sender's chain.
pub(crate) fn sequenced(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    seq: Seq,
    sender: DeviceId,
    position: u64,
) -> Result<()> {
    tx.put(LOG, &seq_key(space, seq), &(sender, position))
}

/// The sender and chain position noted by the sequenced delivery.
pub(crate) fn sender_position(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    seq: Seq,
) -> Result<Option<(DeviceId, u64)>> {
    tx.get(LOG, &seq_key(space, seq))
}

/// This device joins `space`, or returns to it, where the senders' chains stand at `heads`: what
/// lies between them and the heads it knew is owed to it. Called before it takes the new heads.
pub(crate) fn joined(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    heads: &[rtk_proto::ChainHead],
) -> Result<()> {
    let left = space::find(ctx.tx, space)?.map_or(Seq(0), |record| record.cursor);
    let (from, mut owed, omitted) = match ctx.tx.get::<Fetch>(FETCH, space.as_bytes())? {
        Some(before) => {
            let answered = |device: &DeviceId| before.answered.contains_key(device);
            let finished = !before.declared.is_empty() && before.first.iter().all(answered);
            let from = if finished { left } else { before.from };
            (from, before.owed, before.omitted)
        }
        None => (left, Positions::default(), Positions::default()),
    };
    for head in heads {
        let known = crate::chain::load(ctx.tx, space, head.sender)?.map_or(0, |held| held.position);
        if known < head.position {
            owed.insert(head.sender, known + 1, head.position);
        }
    }
    ctx.tx.put_with_secret(
        FETCH,
        space.as_bytes(),
        &Fetch {
            from,
            owed,
            omitted,
            declared: Vec::new(),
            first: BTreeSet::new(),
            answered: BTreeMap::new(),
            ask: None,
        },
        None,
    )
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

/// What an entry holds, unless its time is over or it was taken out of the archive.
fn open(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    archive: ArchiveId,
    epoch: &AeadKey,
    entry: &ArchivedCiphertext,
) -> Result<Option<ArchivedMessage>> {
    let message = entry.annotation.statement.message_ref();
    let header = &entry.header.statement;
    if entry.expires <= ctx.now
        || tightened(record, message.seq, header)
        || crate::facts::withdrawn(ctx, record.space, message.seq)?
    {
        return Ok(None);
    }
    let bytes = archive::entry_bytes(archive, epoch, entry)?;
    let body = crate::store::stored_body(&bytes)?;
    Ok(Some(ArchivedMessage {
        message,
        sender: crate::facts::sender(ctx.tx, &entry.header)?
            .ok_or_else(|| crate::store::missing("archived author"))?,
        on_behalf_of: crate::delegate::writer(ctx, header)?,
        thread: header.thread,
        kind: header.kind.clone(),
        at: entry.annotation.statement.delivered_at,
        host_readable: crate::transparent::travels(record, &header.kind)?,
        body: crate::SealedBodyView::of(&body, None, None),
    }))
}

/// This device's archive of the space with the key that opens it, where this person may read it.
fn readable(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<Option<(ArchiveId, AeadKey)>> {
    let archive = archive_id(record.space)?;
    if policy(record).is_none()
        || !record.policy.holds_at(ctx.principal()?, "read", ctx.now)
        || epoch_number(ctx, archive)?.is_none()
    {
        return Ok(None);
    }
    Ok(Some((archive, archive::epoch_key(ctx.tx, archive)?)))
}

/// The archived message at `seq`, if this person can read it here.
pub(crate) fn held(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    seq: Seq,
) -> Result<Option<ArchivedMessage>> {
    let Some((archive, epoch)) = readable(ctx, record)? else {
        return Ok(None);
    };
    match ctx
        .tx
        .get::<ArchivedCiphertext>(ENTRY, &entry_after(archive, record.space, seq))?
    {
        Some(entry) => open(ctx, record, archive, &epoch, &entry),
        None => Ok(None),
    }
}

/// The archived message and its author's archived edits of it, oldest first (§6.10). An edit may
/// name any earlier version.
pub(crate) fn versions(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    first: MessageRef,
    author: PrincipalId,
) -> Result<Vec<MessageRef>> {
    let mut versions = vec![first];
    let Some((archive, epoch)) = readable(ctx, record)? else {
        return Ok(versions);
    };
    let from = entry_after(archive, record.space, first.seq);
    each_entry(ctx, archive, Some(from), |ctx, _, entry| {
        let header = &entry.header.statement;
        if header.kind == Kind::Text
            && crate::facts::sender(ctx.tx, &entry.header)? == Some(author)
            && let Some(edit) = open(ctx, record, archive, &epoch, &entry)?
            && let Payload::Text(rtk_proto::TextPayload {
                supersedes: Some(target),
                ..
            }) = &edit.body.payload
            && versions.contains(target)
        {
            versions.push(edit.message);
        }
        Ok(true)
    })?;
    Ok(versions)
}

/// The key just before an entry at `after`, for a walk that starts behind it.
fn entry_after(archive: ArchiveId, space: SpaceId, after: Seq) -> Vec<u8> {
    [archive.0.to_vec(), seq_key(space, after)].concat()
}

fn state(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<State> {
    let held = ctx.tx.get(STATE, record.space.as_bytes())?;
    Ok(held.unwrap_or(State {
        through: Seq(0),
        checked: record.policy.generation,
        swept: ctx.now,
        rotated: ctx.now,
        disclosed: false,
    }))
}

/// Whether a confirmed retrospective time limit covers this message (§8.3). It takes the message
/// out of every archive at once and keeps it out (§7.9). An ordinary new default never does.
pub(crate) fn tightened(record: &SpaceRecord, seq: Seq, header: &rtk_proto::PublicHeader) -> bool {
    rtk_retention::policy::timed_class(&record.policy.tightenings, seq, header) != header.burn_class
}

/// Archive what the space sequenced since the last pass.
fn archive_new(ctx: &mut Ctx<'_>, record: &SpaceRecord, retention: DurationMs) -> Result<bool> {
    let space = record.space;
    let archive = archive_id(space)?;
    let mut state = state(ctx, record)?;
    let started = !state.disclosed;
    if started {
        let hosts = crate::label_state::host_parties(ctx, space, &record.policy)?;
        let host_operated = operator(
            &record.group.history,
            &ctx.identity()?.certificate.statement,
        )
        .is_some_and(|party| hosts.contains(party));
        // The space reads in its ledger who archives it before anything is archived (§7.10).
        crate::derivation::disclose_locally(
            ctx,
            crate::derivation::LocalDisclosure {
                space,
                path: DisclosurePath::Archive,
                recipient_class: RecipientClass::Custodian,
                host_operated,
                expiry: None,
                operation: "archive",
            },
            &retention,
            &archive,
        )?;
        state.disclosed = true;
        ctx.tx.put(STATE, space.as_bytes(), &state)?;
    }
    if state.through >= record.cursor {
        return Ok(started);
    }
    let epoch = epoch_key(ctx, record, retention)?;
    let page: Vec<(Vec<u8>, MessageRecord)> = ctx.tx.scan_after(
        kind::MESSAGE,
        space.as_bytes(),
        Some(&seq_key(space, state.through)),
        STEP,
    )?;
    let full = page.len() == STEP;
    let periods = periods(ctx.tx, space)?;
    for (_, held) in page {
        let reference = held.reference();
        if reference.seq > record.cursor {
            break;
        }
        state.through = reference.seq;
        let Some(retention) = at_send(&periods, reference.seq, retention) else {
            continue;
        };
        let header = &held.header.statement;
        let expires = held
            .annotation
            .statement
            .delivered_at
            .saturating_add(retention);
        if !matches!(held.status, MessageStatus::Validated | MessageStatus::Own)
            || !is_history(header)
            || expires <= ctx.now
            || crate::dispatch::retention_gate(ctx, reference)?.is_err()
        {
            continue;
        }
        // One that no member could check, or that is gone, stays out and holds up no other.
        let Ok((bytes, body)) = receive::verdict(receive::held_opened(ctx.tx, &held))? else {
            continue;
        };
        if tightened(record, reference.seq, header)
            || !archive::eligible(
                header,
                &body,
                retention,
                held.annotation.statement.delivered_at,
            )
        {
            continue;
        }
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
/// It runs in a space this device left too, and in one that has no archive any more: a copy never
/// outlives the retention it was archived under (§7.9).
fn sweep(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<bool> {
    let space = record.space;
    let archive = archive_id(space)?;
    let Some(epoch) = epoch_number(ctx, archive)? else {
        return Ok(false);
    };
    let mut state = state(ctx, record)?;
    let policy_changed = state.checked != record.policy.generation;
    let sweep_due = policy_changed || ctx.now.saturating_since(state.swept) >= SWEEP;
    let rotation_due = ctx.now.saturating_since(state.rotated) >= ROTATE;
    if !sweep_due && !rotation_due {
        if !ctx.tx.exists(STATE, space.as_bytes())? {
            ctx.tx.put(STATE, space.as_bytes(), &state)?;
        }
        return Ok(false);
    }
    if sweep_due {
        each_entry(ctx, archive, None, |ctx, at, entry| {
            let header = &entry.header.statement;
            let shortened = crate::space_management::message_envelope(ctx.tx, record, header)?
                .retention
                .ceiling()
                .is_some_and(|ceiling| {
                    entry
                        .annotation
                        .statement
                        .delivered_at
                        .saturating_add(ceiling)
                        < entry.expires
                });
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
            rotate(ctx, archive)?;
        }
        state.rotated = ctx.now;
    }
    ctx.tx.put(STATE, space.as_bytes(), &state)?;
    Ok(false)
}

/// Re-wrap the surviving message keys under a fresh epoch key; the old one is overwritten in the
/// same transaction (§7.9).
fn rotate(ctx: &mut Ctx<'_>, archive: ArchiveId) -> Result<u64> {
    let (epoch, plan) = ctx
        .tx
        .get::<(u64, ArchivePlan)>(EPOCH, &archive.0)?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let epoch = epoch
        .checked_add(1)
        .ok_or_else(|| crate::store::corrupt("archive epoch"))?;
    let old = archive::epoch_key(ctx.tx, archive)?;
    let new = AeadKey::generate(ctx.rng);
    each_entry(ctx, archive, None, |ctx, at, mut entry| {
        archive::rewrap(ctx, archive, &old, &new, at, &mut entry)?;
        Ok(true)
    })?;
    put_epoch(ctx, plan.space, archive, plan.retention, epoch, &new)?;
    // A snapshot from before the rotation holds the old key: it is detected at startup.
    ctx.next_generation()?;
    Ok(epoch)
}

/// Answer the members that asked this custodian, one page each.
fn answer(ctx: &mut Ctx<'_>, record: &SpaceRecord, custodians: &[PrincipalId]) -> Result<bool> {
    let space = record.space;
    let asked: Vec<(Vec<u8>, Asked)> = ctx.tx.scan(ASKED, space.as_bytes())?;
    if asked.is_empty() {
        return Ok(false);
    }
    // A burn this endpoint has not heard of yet must not be answered with its content (§8.5).
    crate::facts::require_fresh_in(ctx, space)?;
    let archive = archive_id(space)?;
    let roster = space::roster(ctx, space)?;
    let through = state(ctx, record)?.through;
    let waiting = unanswered(ctx, record, custodians)?;
    let waiting: BTreeSet<DeviceId> = waiting.into_iter().map(|(device, _)| device).collect();
    let mut answered = false;
    for (at, asked) in asked {
        // What this device has not archived yet it would otherwise report as not archived.
        if through < asked.at {
            continue;
        }
        answered = true;
        ctx.tx.delete(ASKED, &at)?;
        let member = roster
            .iter()
            .any(|m| m.device == asked.device && m.principal == asked.principal);
        if !member || !record.policy.holds_at(asked.principal, "read", ctx.now) {
            continue;
        }
        let mut page = build_page(ctx, space, archive, asked.ask.after, asked.at)?;
        page.waiting = waiting.clone();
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
    Ok(answered)
}

/// What this device saw sequenced after `after` and up to `until`, as much as one page takes.
fn build_page(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    archive: ArchiveId,
    after: Seq,
    until: Seq,
) -> Result<Page> {
    let record = space::load(ctx.tx, space)?;
    let epoch = match epoch_number(ctx, archive)? {
        Some(_) => Some(archive::epoch_key(ctx.tx, archive)?),
        None => None,
    };
    let rows: Vec<(Vec<u8>, (DeviceId, u64))> = ctx.tx.scan_after(
        LOG,
        space.as_bytes(),
        Some(&seq_key(space, after)),
        PAGE_LOG,
    )?;
    let full = rows.len() == PAGE_LOG;
    let mut page = Page {
        items: Vec::new(),
        authors: Vec::new(),
        next: None,
        waiting: BTreeSet::new(),
    };
    let mut authors = BTreeMap::new();
    let (mut messages, mut size, mut last) = (0usize, 0usize, after);
    for (key, (sender, position)) in rows {
        let seq: [u8; 8] = crate::store::exact(key.get(16..).unwrap_or_default(), "space log key")?;
        let seq = Seq(u64::from_be_bytes(seq));
        if seq > until {
            break;
        }
        let at = [archive.0.to_vec(), key].concat();
        let entry = match &epoch {
            Some(epoch) => ctx
                .tx
                .get::<ArchivedCiphertext>(ENTRY, &at)?
                .map(|entry| (epoch, entry)),
            None => None,
        };
        let mut message = None;
        if let Some((epoch, entry)) = entry
            && entry.expires > ctx.now
            && !tightened(&record, seq, &entry.header.statement)
            && !crate::facts::withdrawn(ctx, space, seq)?
        {
            let body = archive::entry_bytes(archive, epoch, &entry)?.to_vec();
            if messages > 0 && (messages == PAGE_ITEMS || size + body.len() > PAGE_BYTES) {
                page.next = Some(last);
                break;
            }
            messages += 1;
            size += body.len();
            if let Some(author) = crate::facts::sender(ctx.tx, &entry.header)?
                && let std::collections::btree_map::Entry::Vacant(slot) = authors.entry(author)
                && let Some(mut facts) = crate::facts::load(ctx.tx, author)?
            {
                // The signatures need the device chain; a lookup proves nothing about the past.
                facts.kt.clear();
                slot.insert(facts);
            }
            let attribution = crate::delegate::attribution_of(ctx, &entry.header.statement)?;
            message = Some(PageMessage {
                header: entry.header,
                annotation: entry.annotation,
                body,
                attribution,
            });
        }
        last = seq;
        page.items.push(Item {
            seq,
            sender,
            position,
            message,
        });
    }
    if full && page.next.is_none() && last < until {
        page.next = Some(last);
    }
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

/// The custodian devices, by place, that still have to answer this one: those that were there, and again one
/// that answered while it waited for another that has left since without answering here.
fn unanswered(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    custodians: &[PrincipalId],
) -> Result<Vec<(DeviceId, PrincipalId)>> {
    let Some(mut fetch) = ctx.tx.get::<Fetch>(FETCH, record.space.as_bytes())? else {
        return Ok(Vec::new()); // It was here from the start.
    };
    let me = crate::chain::own_slot(ctx, record.space)?;
    let roster = space::roster(ctx, record.space)?;
    let mut there: Vec<(DeviceId, PrincipalId)> =
        crate::chain::placed(ctx.tx, record.space, &roster)?
            .into_iter()
            .filter(|member| member.device != me && custodians.contains(&member.principal))
            .map(|member| (member.device, member.principal))
            .collect();
    there.sort_unstable();
    if fetch.declared != custodians && record.state == SpaceState::Active {
        fetch.declared = custodians.to_vec();
        fetch.first = there.iter().map(|(device, _)| *device).collect();
        ctx.tx.put(FETCH, record.space.as_bytes(), &fetch)?;
    }
    let here: BTreeSet<DeviceId> = there.iter().map(|(device, _)| *device).collect();
    there.retain(|(device, _)| match fetch.answered.get(device) {
        None => fetch.first.contains(device),
        Some(waited) => waited
            .iter()
            .any(|w| *w != me && !here.contains(w) && !fetch.answered.contains_key(w)),
    });
    Ok(there)
}

/// Ask a custodian device for what this one is owed, or ask the next one when the last did not
/// answer.
fn fetch(ctx: &mut Ctx<'_>, record: &SpaceRecord, custodians: &[PrincipalId]) -> Result<bool> {
    let space = record.space;
    if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
        return Ok(false);
    }
    let waiting = unanswered(ctx, record, custodians)?;
    let Some(fetch) = ctx.tx.get::<Fetch>(FETCH, space.as_bytes())? else {
        return Ok(false);
    };
    if waiting.is_empty() {
        return Ok(false);
    }
    let (next, attempts) = match &fetch.ask {
        None => (0, 0),
        Some(ask) => {
            let wait = ANSWER
                .as_millis()
                .saturating_mul(1 << ask.attempts.min(16))
                .min(ANSWER_MAX.as_millis());
            let place = waiting.iter().position(|(d, _)| *d == ask.custodian);
            match place {
                Some(_) if ctx.now.saturating_since(ask.asked).as_millis() < wait => {
                    return Ok(false);
                }
                Some(place) => ((place + 1) % waiting.len(), ask.attempts + 1),
                None => (0, ask.attempts), // It left the space.
            }
        }
    };
    let from = fetch.from;
    ask(ctx, record, fetch, waiting[next], from, attempts)?;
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
    mut fetch: Fetch,
    (custodian, principal): (DeviceId, PrincipalId),
    after: Seq,
    attempts: u32,
) -> Result<()> {
    let request = RequestId::from_bytes(ctx.random());
    // A retry or the next page retires the old key. Otherwise history
    // could reopen a whole page after individual archive entries burn.
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(ctx.random());
    fetch.ask = Some(Ask {
        request,
        custodian,
        after,
        asked: ctx.now,
        attempts,
    });
    ctx.tx.put_with_secret(
        FETCH,
        record.space.as_bytes(),
        &fetch,
        Some(seed.as_slice()),
    )?;
    control(
        ctx,
        record,
        principal,
        REQUEST_CONTROL,
        &ArchiveRequest {
            request,
            custodian,
            key: crate::keys::agreement_from_seed(&seed).public_key(),
            after,
        },
    )
}

/// A member asked for the archive at `at`: the named custodian device answers at its next pass.
pub(crate) fn receive_request(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    at: Seq,
    principal: PrincipalId,
    device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let ask: ArchiveRequest = rtk_codec::from_slice(bytes)?;
    let me = ctx.principal()?;
    if ask.custodian != crate::chain::own_slot(ctx, record.space)?
        || !policy(record).is_some_and(|(custodians, _)| custodians.contains(&me))
    {
        return Ok(());
    }
    // One open request per device: a repeated one replaces it.
    let key = crate::chain::member_key(ctx.tx, record.space, principal, device)?;
    ctx.tx.put(
        ASKED,
        &key,
        &Asked {
            device,
            principal,
            at,
            ask,
        },
    )
}

/// A custodian's page: keep what verifies, note what it accounts for, and ask for the next.
pub(crate) fn receive_page(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender: (DeviceId, PrincipalId),
    bytes: &[u8],
) -> Result<()> {
    let space = record.space;
    let sender = (
        crate::chain::slot(ctx.tx, space, sender.1, sender.0)?,
        sender.1,
    );
    let control: PageControl = rtk_codec::from_slice(bytes)?;
    let (Some(mut fetch), Some((_, retention))) = (
        ctx.tx.get::<Fetch>(FETCH, space.as_bytes())?,
        policy(record),
    ) else {
        return Ok(());
    };
    let Some(ask) = fetch
        .ask
        .take_if(|ask| ask.request == control.request && ask.custodian == sender.0)
    else {
        return Ok(());
    };
    let seed = fetch_seed(ctx, space)?;
    let aad = page_aad(space, ask.request, ctx.inner.device)?;
    let page: Page = rtk_codec::from_slice(&rtk_crypto::hpke_open(
        &crate::keys::agreement_from_seed(&seed),
        PAGE_INFO,
        &aad,
        &control.sealed,
    )?)?;
    if page.items.len() > PAGE_LOG
        || page.authors.len() > PAGE_ITEMS
        || !in_order(&page.items, ask.after)
    {
        return Err(Outcome::Malformed.into());
    }
    for facts in page.authors {
        // Facts already held may say more than the custodian's; only a stranger's are needed.
        if crate::facts::load(ctx.tx, facts.credential.statement.principal_id)?.is_none()
            && let Err(outcome) = verdict(crate::device_history::take_card(ctx, facts, |facts| {
                crate::facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts)
            }))?
        {
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Archives,
                "archived author not authenticated",
                space = record.space,
                outcome
            );
        }
    }
    let epoch = epoch_key(ctx, record, retention)?;
    for item in page.items {
        if item.seq >= record.joined_at
            || crate::chain::load(ctx.tx, space, item.sender)?
                .is_none_or(|head| item.position == 0 || item.position > head.position)
        {
            continue;
        }
        // Whoever asks this device later gets the same account of the space.
        let account =
            |ctx: &Ctx<'_>| sequenced(ctx.tx, space, item.seq, item.sender, item.position);
        if !ctx.tx.exists(LOG, &seq_key(space, item.seq))? {
            account(ctx)?;
        }
        let Some(message) = item.message else {
            if fetch.owed.remove(item.sender, item.position) {
                fetch
                    .omitted
                    .insert(item.sender, item.position, item.position);
            }
            continue;
        };
        let device = message.header.statement.sender_device;
        let author = crate::facts::sender(ctx.tx, &message.header)?;
        let named = message.annotation.statement.seq == item.seq
            && match author {
                Some(author) => crate::chain::slot(ctx.tx, space, author, device)? == item.sender,
                None => device == item.sender,
            };
        match verdict(if named {
            import(ctx, record, retention, &epoch, message)
        } else {
            Err(Outcome::HeaderMismatch.into())
        })? {
            Ok(()) => {
                // The message itself says who sent it, whatever another custodian said before.
                account(ctx)?;
                fetch.owed.remove(item.sender, item.position);
                fetch.omitted.remove(item.sender, item.position);
            }
            // Still owed: another custodian may have what this one altered.
            Err(outcome) => {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Archives,
                    "archived message refused",
                    space = record.space,
                    seq = item.seq,
                    sender = item.sender,
                    outcome
                );
            }
        }
    }
    match page.next {
        // Each page moves forward, or the custodian is not followed further.
        Some(next) if next > ask.after && next < record.joined_at => {
            self::ask(ctx, record, fetch, sender, next, 0)
        }
        _ => {
            // Asked again, it no longer waits for whoever had left by then, whatever it says: so
            // each departure costs each custodian one more answer at most.
            let here = space::roster(ctx, space)?;
            let here = crate::chain::placed(ctx.tx, space, &here)?;
            let before = fetch.answered.remove(&sender.0).unwrap_or_default();
            let mut waited = page.waiting;
            waited.retain(|device| {
                fetch.first.contains(device)
                    && (!before.contains(device) || here.iter().any(|m| m.device == *device))
            });
            fetch.answered.insert(sender.0, waited);
            ctx.tx
                .put_with_secret(FETCH, space.as_bytes(), &fetch, None)
        }
    }
}

/// Whether a page goes forward in the space's log and in each sender's chain. So no message stands
/// for two positions, and one that is withheld leaves its position owed or declared omitted.
fn in_order(items: &[Item], after: Seq) -> bool {
    let mut last = after;
    let mut positions = BTreeMap::new();
    items.iter().all(|item| {
        let forward = item.seq > last;
        last = item.seq;
        let before = positions.insert(item.sender, item.position);
        forward && before.is_none_or(|before| before < item.position)
    })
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
    let retention = at_send(&periods(ctx.tx, record.space)?, source.seq, retention)
        .ok_or(Outcome::PolicyDenied)?;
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
        || !archive::eligible(
            header,
            &SealedBody::from_plaintext(&message.body)?,
            retention,
            message.annotation.statement.delivered_at,
        )
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let at = archive::entry_key(archive, source);
    if expires <= ctx.now
        || tightened(record, source.seq, header)
        || ctx.tx.exists(ENTRY, &at)?
        || ctx.tx.exists(ERASED, &at)?
        || crate::facts::withdrawn(ctx, source.space, source.seq)?
    {
        return Ok(());
    }
    archive::verify_copy(ctx, &message.header, &message.annotation, &message.body)?;
    if let Some(attribution) = &message.attribution {
        crate::delegate::keep_attribution(ctx, header, attribution)?;
    }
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
                let mut spaces = Vec::new();
                for record in space::all(ctx.tx)? {
                    if policy(&record).is_some() && record.state == SpaceState::Active
                        || ctx.tx.exists(EPOCH, &archive_id(record.space)?.0)?
                    {
                        spaces.push(record.space);
                    }
                }
                Ok(spaces)
            })
            .await?;
        for space in archived {
            for step in [Step::Archive, Step::Sweep, Step::Answer, Step::Fetch] {
                let result = self
                    .run_disclosing(move |ctx| {
                        let record = space::load(ctx.tx, space)?;
                        let held = policy(&record);
                        if matches!(step, Step::Sweep) {
                            return sweep(ctx, &record);
                        }
                        let Some((custodians, retention)) = held else {
                            return Ok(false);
                        };
                        if record.state != SpaceState::Active {
                            return Ok(false);
                        }
                        let custodian = custodians.contains(&ctx.principal()?);
                        match step {
                            Step::Archive if custodian => archive_new(ctx, &record, retention),
                            Step::Answer if custodian => answer(ctx, &record, &custodians),
                            Step::Fetch => fetch(ctx, &record, &custodians),
                            Step::Archive | Step::Answer | Step::Sweep => Ok(false),
                        }
                    })
                    .await;
                match result {
                    Ok(true) => self.notify(),
                    Ok(false) => {}
                    Err(error) => {
                        rtk_env::log::note!(
                            Debug,
                            rtk_env::log::Step::Archives,
                            "archive step deferred",
                            space,
                            outcome = error.outcome()
                        );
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
            policy(&record).ok_or(SdkError::Outcome(Outcome::NotFound))?;
            rotate(ctx, archive_id(space)?)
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
            let (mut owed, mut omitted) = (0, 0);
            if let Some(fetch) = ctx.tx.get::<Fetch>(FETCH, space.as_bytes())? {
                owed = fetch.owed.count();
                omitted = fetch.omitted.count();
            }
            let waiting = unanswered(ctx, &record, &custodians)?;
            let unanswered: BTreeSet<PrincipalId> = waiting.iter().map(|(_, p)| *p).collect();
            Ok(SpaceArchive {
                notices: notices(&record.group.history, &space::roster(ctx, space)?),
                custodian: custodians.contains(&me),
                epoch: epoch_number(ctx, archive_id(space)?)?,
                complete: record.state == SpaceState::Active && unanswered.is_empty(),
                owed,
                omitted,
                unanswered: unanswered.into_iter().collect(),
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
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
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
                messages.extend(open(ctx, &record, archive, &epoch, &entry)?);
                Ok(true)
            })?;
            Ok(messages)
        })
        .await
    }

    /// One archived message, as [`Self::archived_messages`] shows it.
    pub async fn archived_message(&self, message: MessageRef) -> Result<ArchivedMessage> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, message.space)?;
            held(ctx, &record, message.seq)?
                .filter(|held| held.message == message)
                .ok_or_else(|| Outcome::NotFound.into())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A custodian that names one message twice, or a sender's positions out of order, could clear
    /// what it withholds without saying so.
    #[test]
    fn a_page_goes_forward_in_the_log_and_in_every_chain() {
        let [one, other] = [1, 2].map(|n| DeviceId::from_bytes([n; 16]));
        let page = |items: &[(u64, DeviceId, u64)]| {
            let items: Vec<Item> = items
                .iter()
                .map(|&(seq, sender, position)| Item {
                    seq: Seq(seq),
                    sender,
                    position,
                    message: None,
                })
                .collect();
            in_order(&items, Seq(4))
        };
        assert!(page(&[]));
        assert!(page(&[(5, one, 3), (6, other, 1), (9, one, 4)]));
        assert!(!page(&[(5, one, 3), (5, one, 4)]), "one message, twice");
        assert!(!page(&[(5, one, 3), (6, one, 3)]), "one position, twice");
        assert!(!page(&[(5, one, 4), (6, one, 3)]), "backwards");
        assert!(!page(&[(4, one, 3)]), "of the page before");
    }
}
