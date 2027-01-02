//! The principal identity lifecycle at the endpoint (§4.5, §4.6, §12.9, F1, §19).
//!
//! Controller-set changes, one-key high-risk statements, vetoes and recovery announcements are
//! authority events: a device submits each to the principal's sequencer, which journals it
//! under the principal's scope and returns a broker-signed receipt of its position and time.
//! This module keeps every journal entry it verified: the receipts of its own submissions, the
//! sequencer's identity log (how every device of the principal learns of a proposal), and the
//! sealed notices other devices broadcast. The controller set in force and the state of every
//! objection window are never stored: they are derived from those entries by
//! [`rtk_identity::replay_identity`], which runs the identity crate's evaluators at the
//! sequencer's times.
//!
//! A proposal is broadcast when it is proposed: the proposing device seals a notice into every
//! space the principal belongs to, and every device of the principal, as soon as it holds the
//! event (from the principal's journal or from a notice in a shared space), seals it into each of
//! its own spaces it has not reached from there, once per space. A device that joins a space
//! while an event's window is open carries the event there. Members of those spaces record the
//! notices of other principals, so they see the event and, for a recovery, withhold the
//! recovered principal's high-risk rights until its window closes.
//!
//! A principal that lost every device has none left to broadcast its recovery or re-issuance.
//! Its journal reaches every space it belongs to all the same: in each identity maintenance
//! round, every member of a space reads the identity journal of each other principal of the
//! space from the sequencer, through the space, and records what it reads as it records a
//! broadcast notice, each entry authenticated by its journal receipt and its own signatures. No
//! member depends on another member, or on the identity authority sharing a space with the
//! principal, to learn of it. A principal whose org a peer of this endpoint's broker homes has
//! its journal sequenced there, and its receipts signed with that peer's key, which this
//! endpoint takes from the partner list its own org signs (§18.1).

use futures::{StreamExt, stream::FuturesUnordered};
use rtk_broker::wire::{
    AuthorityAccess, IdentityLog, IdentityLogProgress, IdentityLogRead, IdentityReceipt,
    IdentitySequenced, IdentitySubmit,
};
use rtk_env::log::{Step, note};
use rtk_identity::{
    DeviceControllerVeto, DeviceSetChange, IdentityContext, IdentityEvent, IdentityRecord,
    IdentityState, JournaledIdentity, RecoveryState, StatementRecord, StatementState,
};
use rtk_proto::{
    AuthorityEvent, ControlPayload, ControllerStatementBody, Payload, Signed,
    SignedControllerStatement,
};
use rtk_types::{OrgId, Outcome, PrincipalId, ProposalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::endpoint::Ctx;
use crate::store::{Tx, kind};
use crate::{BrokerClient, Endpoint, Result, SdkError};

/// The domain control name of a broadcast identity notice.
pub(crate) const IDENTITY_CONTROL: &str = "rtk-sdk.identity";
// Checked pages survive cancellation. Only finish advances the applied cursor.
const CHECKED_PAGE: &str = "checked-identity-page";
type CheckedPage = (rtk_crypto::VerifyingKey, u64, Vec<IdentityNotice>);
const CURSOR: &[u8] = b"identity-cursor";
/// Where a read without a session goes on that stopped before the end.
const APPEAL_CURSOR: &[u8] = b"appeal-cursor";
const NOTICE_LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 256 * 1024,
    max_depth: 24,
    max_seq_len: 256,
};
// The broker allows thirty seconds for an admitted page, which it may have to ask the principal's
// home for, plus its lookup round.
const PAGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(35);
/// How long an identity submission waits for the sequencer's receipt.
const SUBMIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
/// Identity-log pages one read of a journal takes at most, each of at most the broker's page of
/// entries.
const MAX_LOG_PAGES: usize = 64;
/// Identity-journal pages one maintenance round reads for all the other principals of this
/// device's spaces together: the bound one round has for this device's own principal's journal.
/// Each page holds at most the broker's page of entries (128), and each request has its own
/// timeout, so a round's member reads stay within this many requests whatever the membership.
pub(crate) const MEMBER_READ_PAGES: usize = MAX_LOG_PAGES;
/// The principal after which the next round's member reads start.
const MEMBER_NEXT: &[u8] = b"member-identity-next";
/// Per principal: whether a home route existed, then (partner, space) to try next.
const MEMBER_ROUTE: &str = "member-identity-route";
type Route = (bool, SpaceId);

struct MemberRead {
    principal: PrincipalId,
    route: Route,
    successor: Route,
    had_home: bool,
    direct: bool,
    spaces: crate::departure::Affected,
    /// The pages read in this round and not recorded yet.
    reading: Option<Reading>,
}

/// Signed sequencer times of complete reads. Older entries dated by
/// the observing device cannot prove that an objection window ended.
const READ_AT: &[u8] = b"identity-sequencer-read-at";
const PEER_READ: &str = "member-journal-sequencer-read-at";

fn completed_at(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Option<Timestamp>> {
    if principal == ctx.principal()? {
        ctx.tx.get(kind::SINGLETON, READ_AT)
    } else {
        ctx.tx.get(PEER_READ, principal.as_bytes())
    }
}

/// A high-risk decision that relied on silence needs a completed read
/// through the end of its window. Broadcast proposals alone cannot prove it.
pub(crate) fn unopposed(
    ctx: &Ctx<'_>,
    decision: &SignedControllerStatement,
    by: Timestamp,
) -> Result<bool> {
    Ok(unopposed_times(ctx, decision.statement.principal)?
        .get(&decision.digest()?)
        .is_some_and(|at| *at <= by))
}

/// One replay for all decisions by the same author in a transaction.
pub(crate) fn unopposed_times(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
) -> Result<std::collections::BTreeMap<[u8; 32], Timestamp>> {
    Ok(applied(ctx, principal, |_| true)?
        .into_iter()
        .filter_map(|record| match record.state {
            StatementState::Applied { at } => Some((record.digest, at)),
            _ => None,
        })
        .collect())
}

/// Only a signed read through the effective time proves an unopposed decision.
pub(crate) fn applied(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    matches: impl Fn(&ControllerStatementBody) -> bool,
) -> Result<Vec<StatementRecord>> {
    let Some(read) = completed_at(ctx, principal)? else {
        return Ok(Default::default());
    };
    let through = read_through(ctx, principal)?;
    let Ok(state) = crate::receive::verdict(state_of(ctx, principal))? else {
        return Ok(Default::default());
    };
    Ok(state
        .statements
        .into_iter()
        .filter(|record| matches(&record.statement.statement.body))
        .filter(|record| matches!(record.state,StatementState::Applied { at } if record.position <= through && at <= read))
        .collect())
}

/// The controller set each principal's journal put in force here.
const IN_FORCE: &str = "controllers-in-force";
/// The proof of its own membership this device keeps for each space.
const MEMBERSHIP_UPGRADED: &str = "identity-membership-upgraded";

/// A journaled identity event and the sequencer's signed receipt for it: the copy each device
/// keeps and the body of a broadcast notice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityNotice {
    /// The sequencer's signed receipt of position and time.
    pub receipt: Signed<IdentitySequenced>,
    /// The event.
    pub event: AuthorityEvent,
}

/// What a controller statement submission did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControllerWrite {
    /// The statement is in effect.
    Applied,
    /// One valid controller signature opened the objection window; it has no effect yet.
    Pending(rtk_identity::PendingChange),
    /// A valid, timely veto stopped it.
    Vetoed,
    /// It and a competing change vetoed one another: only the identity authority's
    /// re-identification resolves the controller set now (§12.9).
    Contested,
}

/// Where a reveal stands that fewer controller keys signed than reveal at once (§12.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevealStanding {
    /// No controller put it before the principal's devices.
    Unasked,
    /// They may still object, until then.
    Waits(Timestamp),
    /// One objected, or it was signed with a key that no longer counts.
    Stopped,
    /// Nobody objected in time.
    Settled,
}

/// The proposal ID a pending statement or recovery event is shown and vetoed by.
pub fn proposal_id(digest: &[u8; 32]) -> ProposalId {
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    ProposalId::from_bytes(id)
}

/// Only a verified credential assigns a journal to an org. The broker directory
/// is not a trust anchor, even for members this endpoint has never heard of.
fn journal_key(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<rtk_crypto::VerifyingKey> {
    if principal == ctx.principal()? {
        return Ok(ctx.inner.trust.broker);
    }
    let facts = crate::facts::load(ctx.tx, principal)?.ok_or(Outcome::PolicyInputStale)?;
    let credential = &facts.credential.statement;
    if ctx
        .inner
        .trust
        .org_roots
        .iter()
        .any(|root| root.org() == credential.org)
    {
        return Ok(ctx.inner.trust.broker);
    }
    credential.require_home()?;
    let partner = crate::partner::find(ctx.tx, credential.org)?.ok_or(Outcome::PolicyInputStale)?;
    crate::server_keys::newest(ctx.tx, partner.broker.broker)
}

pub(crate) fn device_events(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: rtk_types::DeviceId,
) -> Result<Vec<rtk_explain::explain::DeviceEvent>> {
    let mut events = Vec::new();
    for notice in entries_of(ctx.tx, principal, ctx.principal()? == principal)? {
        if !matches!(notice.event, AuthorityEvent::IdentityRecord { .. }) {
            continue;
        }
        // Checked when it was taken in, maybe under a key that the server has replaced since.
        let key = journal_key(ctx, notice.receipt.statement.principal)?;
        let key = crate::server_keys::of_kept(ctx.tx, key, &notice.receipt)?;
        let event = verify_with(&key, &notice)?;
        if let IdentityEvent::Record(IdentityRecord::Posture {
            status: Some(status),
            ..
        }) = &event
        {
            let facts = crate::facts::load(ctx.tx, principal)?.ok_or(Outcome::NotAdmitted)?;
            let root = crate::trust::root(ctx, facts.credential.statement.org)?;
            if rtk_identity::ControllerStatus::verify(
                status,
                principal,
                &root,
                notice.receipt.statement.sequenced_at,
            )
            .is_ok_and(|status| status.deciding == Some(device))
                && !events
                    .iter()
                    .any(|event: &rtk_explain::explain::DeviceEvent| {
                        event.category == "deciding-device"
                    })
            {
                events.push(rtk_explain::explain::DeviceEvent {
                    position: notice.receipt.statement.position,
                    at: notice.receipt.statement.sequenced_at,
                    category: "deciding-device",
                });
            }
        }
        let IdentityEvent::Record(IdentityRecord::DeviceSet(change)) = event else {
            continue;
        };
        if change.principal() != principal {
            return Err(crate::store::corrupt("device journal principal"));
        }
        let category = match change {
            DeviceSetChange::Admitted { certificate, .. }
                if certificate.statement.device == device =>
            {
                "device-admitted"
            }
            DeviceSetChange::Removed { removal, .. } if removal.statement.device == device => {
                let facts = crate::facts::load(ctx.tx, principal)?.ok_or(Outcome::NotAdmitted)?;
                if !facts.removals.iter().any(|held| held.removal == removal)
                    || !crate::departure::decision_read(ctx, &facts, &removal)?
                {
                    continue;
                }
                "device-removal"
            }
            DeviceSetChange::KeyRotated { rotation, .. } if rotation.device == device => {
                "device-key-rotated"
            }
            _ => continue,
        };
        events.push(rtk_explain::explain::DeviceEvent {
            position: notice.receipt.statement.position,
            at: notice.receipt.statement.sequenced_at,
            category,
        });
    }
    Ok(events)
}

fn verify(ctx: &Ctx<'_>, notice: &IdentityNotice) -> Result<IdentityEvent> {
    let key = journal_key(ctx, notice.receipt.statement.principal)?;
    verify_with(&key, notice)
}

/// [`verify`] where `key` is known to sign the receipts of that journal.
fn verify_with(key: &rtk_crypto::VerifyingKey, notice: &IdentityNotice) -> Result<IdentityEvent> {
    notice.receipt.verify(key)?;
    let Ok(Some(event)) = IdentityEvent::from_authority(&notice.event) else {
        // The broker takes no such entry. Where one is there all the same, this device reads the
        // journal no further than that, and says so.
        note!(
            Error,
            Step::Journal,
            "the server's identity journal holds an entry that nobody can read; ask whoever runs the server",
            principal = notice.receipt.statement.principal,
            position = notice.receipt.statement.position
        );
        return Err(Outcome::Malformed.into());
    };
    if notice.receipt.statement.event != notice.event.dedup_key()?.0
        || event.principal() != notice.receipt.statement.principal
    {
        return Err(Outcome::SignatureInvalid.into());
    }
    Ok(event)
}

/// Whether an entry may take something from somebody. Only what gives, renews or continues does not,
/// so an entry of a new kind counts as one that does. A key or code that its owner replaces continues
/// what there was, and a long journal consists mostly of those.
fn takes_away(notice: &IdentityNotice) -> bool {
    use rtk_identity::DeviceSetChange as Change;
    let Ok(Some(event)) = IdentityEvent::from_authority(&notice.event) else {
        return false;
    };
    !matches!(
        event,
        IdentityEvent::Record(
            IdentityRecord::DeviceSet(
                Change::Admitted { .. }
                    | Change::KeyRotated { .. }
                    | Change::RecoveryBound { .. }
                    | Change::RecoveryRotated { .. }
            ) | IdentityRecord::Recertified { .. }
                | IdentityRecord::BindingEvidence { .. }
                | IdentityRecord::Renewal(_)
        )
    )
}

/// What was read of a principal's identity journal in one go and is not recorded yet.
///
/// Deriving somebody's devices goes through all of their journal. So the pages that are there are
/// recorded together: once for each page would make a long journal take far longer than its length.
/// A page that takes something away is recorded before the next one is asked for.
struct Reading {
    principal: PrincipalId,
    org: Option<OrgId>,
    /// The key that signs what the journal's broker says of it ([`journal_key`]).
    key: rtk_crypto::VerifyingKey,
    /// The positions read through before and now.
    after: u64,
    through: u64,
    notices: Vec<IdentityNotice>,
    staged: Vec<u64>,
    read_at: Option<Timestamp>,
    /// Whether an entry read now takes something away ([`takes_away`]).
    takes_away: bool,
}

// A restored operator can revoke a logged principal before learning its card.
// Only the local broker can have acknowledged that removal.
fn reading_key(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<rtk_crypto::VerifyingKey> {
    if ctx
        .tx
        .exists(crate::resumption::UNREAD, principal.as_bytes())?
        && ctx
            .tx
            .exists(kind::LOGGED_AT_RESTORE, principal.as_bytes())?
        && crate::facts::load(ctx.tx, principal)?.is_none()
    {
        return Ok(ctx.inner.trust.broker);
    }
    journal_key(ctx, principal)
}

impl Reading {
    fn begin(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Self> {
        let after = read_through(ctx, principal)?;
        let facts = crate::facts::load(ctx.tx, principal)?;
        Ok(Self {
            principal,
            org: facts.map(|facts| facts.credential.statement.org),
            key: reading_key(ctx, principal)?,
            after,
            through: after,
            notices: Vec::new(),
            staged: Vec::new(),
            read_at: None,
            takes_away: false,
        })
    }

    /// Whether nothing was read, so that a read that failed leaves nothing to record.
    fn is_empty(&self) -> bool {
        self.through == self.after
    }

    /// Record what was read: each entry as its broadcast notice would be, and the position read
    /// through. Returns that position.
    fn finish(self, ctx: &mut Ctx<'_>) -> Result<u64> {
        let principal = self.principal;
        // Another read may have come further meanwhile.
        let through = self.through.max(read_through(ctx, principal)?);
        let own = principal == ctx.principal()?;
        if own {
            ctx.tx.put(kind::SINGLETON, CURSOR, &through)?;
        } else {
            ctx.tx
                .put(kind::AUTHORITY_CURSOR, principal.as_bytes(), &through)?;
        }
        if reading_key(ctx, principal)? != self.key {
            return Err(Outcome::PolicyInputStale.into());
        }
        // Only a verified terminal page dates the read. A concurrent or replayed
        // handover must not roll a newer sequencer observation back.
        if let Some(at) = self.read_at
            && completed_at(ctx, principal)?.is_none_or(|held| held < at)
        {
            if own {
                ctx.tx.put(kind::SINGLETON, READ_AT, &at)?;
            } else {
                ctx.tx.put(PEER_READ, principal.as_bytes(), &at)?;
            }
        }
        take_on(ctx, principal, &self.notices, (self.after, through))?;
        for after in self.staged {
            ctx.tx
                .delete(CHECKED_PAGE, &position_key(principal, after))?;
        }
        if own {
            for notice in &self.notices {
                deliver(ctx, notice, None)?;
            }
        }
        keep_in_force(ctx, principal, false)?;
        if self.read_at.is_some() {
            crate::derivation::reconsider(ctx, principal)?;
        }
        Ok(through)
    }
}

/// The entries of a page of `principal`'s journal, read after `after`, and the position it lets this
/// endpoint read on from (§4.6): the page's progress must verify with `key`, the one this endpoint
/// expects for that principal's journal, name the principal, the position read after and the page's
/// last position, and cover exactly the page's receipts, each of them inside the range. Any other
/// page is refused (`signature-invalid`), and the position held stays where it was: no broker
/// that forwards a page moves a reader on through it, nor holds back an entry it covers. Each entry
/// has to be authenticated by its receipt and about that principal.
fn checked(
    key: &rtk_crypto::VerifyingKey,
    principal: PrincipalId,
    after: u64,
    page: IdentityLog,
) -> Result<(u64, Vec<IdentityNotice>, Option<Timestamp>)> {
    let invalid = || SdkError::Outcome(Outcome::SignatureInvalid);
    let progress = page.progress.as_ref().ok_or_else(invalid)?.verify(key)?;
    if progress.principal != principal
        || progress.after != after
        || progress.through != page.through
        || progress.receipts != IdentityLogProgress::receipts(&page.entries)?
    {
        return Err(invalid());
    }
    let mut last = after;
    for entry in &page.entries {
        let position = entry.receipt.statement.position;
        if position <= last || position > progress.through {
            return Err(invalid());
        }
        last = position;
    }
    let through = progress.through;
    // A journal behind the position held here.
    if through < after {
        return Err(Outcome::PolicyInputStale.into());
    }
    let mut notices = Vec::with_capacity(page.entries.len());
    for entry in page.entries {
        let notice = IdentityNotice {
            receipt: entry.receipt,
            event: entry.event,
        };
        verify_with(key, &notice)?;
        if notice.receipt.statement.principal != principal {
            return Err(Outcome::PolicyDenied.into());
        }
        notices.push(notice);
    }
    let read_at = if through == after {
        progress.read_at
    } else {
        None
    };
    Ok((through, notices, read_at))
}

pub(crate) fn position_key(principal: PrincipalId, position: u64) -> Vec<u8> {
    [principal.as_bytes().as_slice(), &position.to_be_bytes()].concat()
}

/// Record a verified entry of `principal`'s journal; `true` when it was new here. Two different
/// events at one position are equivocation by the sequencer and are refused.
fn record(tx: &Tx<'_>, store: &str, notice: &IdentityNotice) -> Result<bool> {
    let key = position_key(
        notice.receipt.statement.principal,
        notice.receipt.statement.position,
    );
    match tx.get::<IdentityNotice>(store, &key)? {
        Some(held) if held.receipt.statement == notice.receipt.statement => Ok(false),
        Some(_) => {
            note!(
                Refused,
                Step::Journal,
                "two identity events at one journal position",
                principal = notice.receipt.statement.principal,
                position = notice.receipt.statement.position,
                outcome = Outcome::PolicyDenied
            );
            Err(Outcome::PolicyDenied.into())
        }
        None => {
            tx.put(store, &key, notice)?;
            Ok(true)
        }
    }
}

/// Index only authenticated journal receipts, never the signer's clock or
/// arrival time. The signed removal identifies the exact historical transition.
const REMOVAL_RECEIPT: &str = "device-removal-receipt";

pub(crate) fn removal_receipt(
    tx: &Tx<'_>,
    removal: &Signed<rtk_identity::DeviceSetRemoval>,
) -> Result<Option<Timestamp>> {
    tx.get(REMOVAL_RECEIPT, &rtk_codec::to_vec(removal)?)
}

/// The journal notices this endpoint holds for `principal`, in position order.
pub(crate) fn entries_of(
    tx: &Tx<'_>,
    principal: PrincipalId,
    own: bool,
) -> Result<Vec<IdentityNotice>> {
    let store = if own {
        kind::IDENTITY_JOURNAL
    } else {
        kind::IDENTITY_NOTICE
    };
    Ok(tx
        .scan::<IdentityNotice>(store, principal.as_bytes())?
        .into_iter()
        .map(|(_, notice)| notice)
        .collect())
}

/// Where the recovery or re-issuance `announcement` journaled for `principal` stands here at
/// `now`, decided from the journal entries this endpoint holds; `None` when it holds none.
pub(crate) fn recovery_state(
    tx: &Tx<'_>,
    trust: &crate::endpoint::TrustAnchors,
    now: Timestamp,
    principal: PrincipalId,
    own: bool,
    announcement: &Signed<rtk_identity::RecoveryAnnouncement>,
) -> Result<Option<RecoveryState>> {
    let Some(facts) = crate::facts::load(tx, principal)? else {
        return Ok(None);
    };
    let device_set = facts.device_set_with_trust(tx, now, trust)?;
    let root = crate::receive::verdict(crate::trust::root_in(
        tx,
        trust,
        facts.credential.statement.org,
    ))?
    .ok();
    let entries = entries(tx, principal, own)?;
    Ok(rtk_identity::replay_recoveries(
        &entries,
        principal,
        &device_set,
        root.as_ref(),
        &facts.credential.statement.objection_windows,
        present(&entries, now),
    )?
    .into_iter()
    .filter(|record| record.announcement == *announcement)
    // A repetition of it, or one something was taken from, counts for nothing.
    .min_by_key(|record| matches!(record.state, RecoveryState::Refused(_)))
    .map(|record| record.state))
}

/// The journal entries this endpoint holds for `principal`, in position order. Beside a sealed consent
/// of its own principal stands what this device knows of it.
pub(crate) fn entries(
    tx: &Tx<'_>,
    principal: PrincipalId,
    own: bool,
) -> Result<Vec<JournaledIdentity>> {
    let mut entries = Vec::new();
    let mut replacements = false;
    for notice in entries_of(tx, principal, own)? {
        let Ok(Some(mut event)) = IdentityEvent::from_authority(&notice.event) else {
            continue;
        };
        if let IdentityEvent::Statement(statement) = &mut event
            && own
        {
            crate::openings::attach(tx, statement)?;
        }
        replacements |= matches!(
            event,
            IdentityEvent::Record(IdentityRecord::Recertified { .. })
        );
        let at = &notice.receipt.statement;
        entries.push(JournaledIdentity {
            position: at.position,
            sequenced_at: at.sequenced_at,
            event: crate::org_reissue::carried(tx, at, event)?,
        });
    }
    entries.sort_by_key(|entry| entry.position);
    if replacements
        && let Some(facts) = crate::facts::load(tx, principal)?
        && let std::borrow::Cow::Owned(updated) =
            rtk_identity::recertified(&entries, principal, |cert, _| {
                cert.key == facts.authority.key && cert.org == facts.authority.org
            })
    {
        return Ok(updated);
    }
    Ok(entries)
}

/// The time to judge `entries` at: `now`, or a little later where the journal already came further.
/// The broker dates each entry after the one before it and by its own clock. What this device just
/// journaled there would otherwise not have happened yet.
fn present(entries: &[JournaledIdentity], now: Timestamp) -> Timestamp {
    entries
        .iter()
        .map(|entry| entry.sequenced_at)
        .filter(|at| !at.is_ahead_of(now))
        .fold(now, Timestamp::max)
}

/// The time that this principal's own journal has come to ([`present`]).
pub(crate) fn own_present(ctx: &Ctx<'_>) -> Result<Timestamp> {
    Ok(present(&entries(ctx.tx, ctx.principal()?, true)?, ctx.now))
}

/// The entries of `principal`'s identity journal held here, each authenticated by its receipt
/// when it was recorded, in position order: this endpoint's own journal for its own principal
/// (`own`), the entries read or received for any other.
pub(crate) fn journal_entries(
    tx: &Tx<'_>,
    principal: PrincipalId,
    own: bool,
) -> Result<Vec<JournaledIdentity>> {
    entries(tx, principal, own)
}

/// `facts` with only the device-key rotations its principal's identity journal holds here
/// (this endpoint's own journal for its own principal, the entries read or received for any
/// other): what KT publishes follows the journal, so a rotation members learned in a space ahead
/// of it is published once it is journaled, after every space carries the new key (§4.5).
pub(crate) fn journaled_rotations(
    tx: &Tx<'_>,
    mut facts: crate::PrincipalFacts,
    own: bool,
) -> Result<crate::PrincipalFacts> {
    let journaled: Vec<rtk_identity::DeviceKeyRotation> = entries(tx, facts.principal(), own)?
        .into_iter()
        .filter_map(|entry| match entry.event {
            IdentityEvent::Record(IdentityRecord::DeviceSet(DeviceSetChange::KeyRotated {
                rotation,
                ..
            })) => Some(rotation),
            _ => None,
        })
        .collect();
    facts
        .rotations
        .retain(|record| journaled.contains(&record.rotation));
    Ok(facts)
}

/// Replay `principal`'s identity journal at `ctx.now`: this endpoint's own journal for its own
/// principal, the notices it received for any other principal it shares a space with.
pub(crate) fn state_of(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<IdentityState> {
    let own = principal == ctx.principal()?;
    replay(ctx, principal, own, None)
}

/// Whether `principal`'s high-risk rights (`invite`, `admit`, `declassify`, `secret:share`,
/// spending) are withheld from its `device` at `now` (§4.6): a recovery or re-issuance window
/// of the principal is open, or the recovery that brought `device` was vetoed. Decided from the
/// journal entries held here (this endpoint's own journal for its own principal, the broadcast
/// notices for any other) for every principal, whether or not it has a controller set.
pub(crate) fn withheld_from(
    tx: &Tx<'_>,
    trust: &crate::endpoint::TrustAnchors,
    now: Timestamp,
    principal: PrincipalId,
    device: rtk_types::DeviceId,
) -> Result<bool> {
    let recoveries = held_recoveries(tx, trust, now, principal)?;
    if recoveries
        .iter()
        .any(|record| matches!(record.state, RecoveryState::WindowOpen { .. }))
    {
        return Ok(true);
    }
    let vetoed = vetoed(&recoveries);
    if vetoed.is_empty() && recoveries.iter().all(|record| record.event.is_some()) {
        return Ok(false);
    }
    // Whom that device admitted has no more than it has.
    let through = crate::facts::load(tx, principal)?
        .map(|facts| facts.device_set_with_trust(tx, now, trust))
        .transpose()?
        .and_then(|set| set.recovered_through(device));
    // Nor has a recovered device that is announced, but not so that anybody could object to it.
    let hidden = |device| {
        let mut named = recoveries
            .iter()
            .filter(|record| record.announcement.statement.device == Some(device))
            .peekable();
        named.peek().is_some() && named.all(|record| record.event.is_none())
    };
    Ok(vetoed.contains(&device)
        || through.is_some_and(|through| vetoed.contains(&through) || hidden(through)))
}

/// The devices whose recovery met an objection.
fn vetoed(
    recoveries: &[rtk_identity::RecoveryRecord],
) -> std::collections::BTreeSet<rtk_types::DeviceId> {
    recoveries
        .iter()
        .filter(|record| record.state == RecoveryState::Vetoed)
        .filter_map(|record| record.announcement.statement.device)
        .collect()
}

/// The recovery and re-issuance events of `principal` in the journal entries held here (this
/// endpoint's own journal for its own principal, the entries read or received for any other),
/// with where each stands at `now`, for every principal, whether or not it has a controller set.
pub(crate) fn held_recoveries(
    tx: &Tx<'_>,
    trust: &crate::endpoint::TrustAnchors,
    now: Timestamp,
    principal: PrincipalId,
) -> Result<Vec<rtk_identity::RecoveryRecord>> {
    let Some(facts) = crate::facts::load(tx, principal)? else {
        return Ok(Vec::new());
    };
    let mut held = entries(tx, principal, true)?;
    let own = !held.is_empty();
    if !own {
        held = entries(tx, principal, false)?;
    }
    if held.is_empty() {
        return Ok(Vec::new());
    }
    let through = read_through_in(tx, principal, own)?;
    let device_set =
        match crate::identity_recovery::with_waiting(tx, trust, now, &facts, &held, through)? {
            Some((_, shown)) => shown,
            None => facts.device_set_with_trust(tx, now, trust)?,
        };
    let root = crate::receive::verdict(crate::trust::root_in(
        tx,
        trust,
        facts.credential.statement.org,
    ))?
    .ok();
    Ok(rtk_identity::replay_recoveries(
        &held,
        principal,
        &device_set,
        root.as_ref(),
        &facts.credential.statement.objection_windows,
        present(&held, now),
    )?)
}

/// Whether `principal`'s identity has ended (§4.6, §4.7): its identity authority expelled it, or
/// re-issued it (the
/// re-issuance journaled for the replaced principal names no device; the one that marks the new
/// principal names its first device) and that re-issuance stood unvetoed through its objection
/// window, so a new principal took its place without continuity. It is terminal: KT lists no
/// device of an ended principal, and nothing is authorized for it any more.
pub(crate) fn ended(
    tx: &Tx<'_>,
    trust: &crate::endpoint::TrustAnchors,
    now: Timestamp,
    principal: PrincipalId,
) -> Result<bool> {
    if crate::departure::expelled(tx, trust, now, principal)? {
        return Ok(true);
    }
    Ok(reissued_at(tx, trust, now, principal)?.is_some())
}

/// When the re-issuance of `principal`, as [`ended`] describes it, took effect, if one has.
pub(crate) fn reissued_at(
    tx: &Tx<'_>,
    trust: &crate::endpoint::TrustAnchors,
    now: Timestamp,
    principal: PrincipalId,
) -> Result<Option<Timestamp>> {
    Ok(held_recoveries(tx, trust, now, principal)?
        .iter()
        .filter(|record| {
            record.announcement.statement.kind == rtk_identity::RecoveryEventKind::IdentityReissued
                && record.announcement.statement.device.is_none()
        })
        .find_map(|record| match record.state {
            RecoveryState::Applied { at } => Some(at),
            _ => None,
        }))
}

/// Refuse what would act for `principal` once its identity has ended (§4.6).
pub(crate) fn require_not_ended(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<()> {
    if ended(ctx.tx, &ctx.inner.trust, ctx.now, principal)? {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// This principal's identity state, with the local effect of every statement that took effect
/// applied exactly once (a matured consent loosening, a bridge opt-in, a role binding, …). An
/// effect whose input has not reached this device yet (a binding's evidence, a fresh KT head, the
/// opening of a sealed consent) is tried again on a later call, never recorded as done.
pub(crate) fn settle(ctx: &Ctx<'_>) -> Result<IdentityState> {
    let principal = ctx.principal()?;
    let mut state = state_of(ctx, principal)?;
    // An installed binding or a recorded revocation changes what the journal is evaluated
    // against, so the journal is replayed again until neither changes.
    for _ in 0..4 {
        let mut changed = false;
        for record in &state.statements {
            let body = &record.statement.statement.body;
            if matches!(record.state, StatementState::Applied { .. })
                && !matches!(body, ControllerStatementBody::ControllerChange { .. })
                && !body.is_consent_change()
                && !ctx.tx.exists(kind::IDENTITY_EFFECT, &record.digest)?
            {
                let refused = refused(crate::governance::apply_effect(ctx, &record.statement));
                if !awaits_input(&refused) {
                    changed |= refused.is_none()
                        && matches!(body, ControllerStatementBody::RoleBinding(_));
                    ctx.tx
                        .put(kind::IDENTITY_EFFECT, &record.digest, &refused)?;
                }
            }
        }
        changed |= crate::identity_bindings::apply_journaled_revocations(ctx, principal, &state)?;
        if !changed {
            break;
        }
        state = state_of(ctx, principal)?;
    }
    settle_consent(ctx, principal, &state)?;
    crate::identity_bindings::revert_suspect(ctx, &state)?;
    crate::blocks::settle(ctx, Some(&state))?;
    Ok(state)
}

/// Why a statement that took effect changes nothing here, if it does not.
#[track_caller]
fn refused(applied: Result<()>) -> Option<Outcome> {
    let outcome = applied
        .err()
        .map(|error| rtk_types::HasOutcome::outcome(&error));
    if let Some(outcome) = outcome.as_ref().filter(|_| !awaits_input(&outcome)) {
        note!(
            Refused,
            Step::Consent,
            "a matured controller statement could not take local effect",
            outcome
        );
    }
    outcome
}

fn awaits_input(refused: &Option<Outcome>) -> bool {
    matches!(refused, Some(Outcome::NotFound | Outcome::PolicyInputStale))
}

/// The consent statements of `state` in effect, in the order they came into it. What was signed by
/// one key alone waits, and is overtaken by what came into effect meanwhile, on every device alike.
fn consent_in_effect(state: &IdentityState) -> Vec<(Timestamp, &StatementRecord)> {
    let mut order: Vec<_> = state
        .statements
        .iter()
        .filter(|record| record.statement.statement.body.is_consent_change())
        .filter_map(|record| match record.state {
            StatementState::Applied { at } => Some((at, record)),
            _ => None,
        })
        .collect();
    order.sort_by_key(|(at, record)| (*at, record.position));
    order
}

/// The last signed manifest actually installed here, before adding device blocks.
pub(crate) fn signed_manifest<'a>(
    ctx: &Ctx<'_>,
    state: &'a IdentityState,
) -> Result<Option<&'a rtk_proto::ConsentManifest>> {
    for (_, record) in consent_in_effect(state).into_iter().rev() {
        if let Some(next) = record.statement.statement.body.next_manifest()
            && applied_here(ctx, record)?
        {
            return Ok(Some(next));
        }
    }
    Ok(None)
}

pub(crate) fn applied_here(ctx: &Ctx<'_>, record: &StatementRecord) -> Result<bool> {
    Ok(ctx
        .tx
        .get::<Option<Outcome>>(kind::IDENTITY_EFFECT, &record.digest)?
        == Some(None))
}

/// Last reset still in force, and last installed reset since undone.
/// Overtaking is a property of today's replay, never a terminal effect.
pub(crate) fn resets(ctx: &Ctx<'_>, state: &IdentityState) -> Result<(u64, u64)> {
    let (mut standing, mut undone) = (0, 0);
    for record in &state.statements {
        if matches!(
            record.statement.statement.body.opened(),
            ControllerStatementBody::ConsentReset { .. }
        ) && applied_here(ctx, record)?
        {
            match record.state {
                StatementState::Applied { .. } => standing = standing.max(record.position),
                StatementState::Suspect => undone = undone.max(record.position),
                _ => {}
            }
        }
    }
    Ok((standing, undone))
}

/// Put in force here what the consent statements in effect say (§12.9), each once.
///
/// A sealed one whose opening is not here holds up every later one that changes the manifest: what
/// those were made from is not known. A [`ControllerStatementBody::ConsentReset`] ends that. Whether
/// one counts, and what it voids, follows from the journal alone, so that every device comes to the
/// same answer whichever openings it holds.
fn settle_consent(ctx: &Ctx<'_>, principal: PrincipalId, state: &IdentityState) -> Result<()> {
    let order = consent_in_effect(state);
    let (mut void_through, undone) = resets(ctx, state)?;
    let mut waits = false;
    for (index, (at, record)) in order.iter().enumerate() {
        let body = record.statement.statement.body.opened();
        let effect: Option<Option<Outcome>> = ctx.tx.get(kind::IDENTITY_EFFECT, &record.digest)?;
        // What may be derived from one message is no part of the manifest, and waits for nothing.
        let apart = matches!(
            body,
            ControllerStatementBody::DerivativeRelax { .. }
                | ControllerStatementBody::DerivativeLoosen { .. }
                | ControllerStatementBody::LiftThread { .. }
        );
        if effect == Some(None) || effect.is_some() && !apart {
            continue;
        }
        if !apart && record.position < void_through {
            continue;
        }
        // Anybody who reads the journal can repeat a statement with its signatures in another order,
        // or without one of them, and it has another digest then.
        let earlier = &order[..index];
        let same = |other: &StatementRecord| {
            other.statement.statement.closed() == record.statement.statement.closed()
        };
        // A veto or loss of standing answers the signed content too. A
        // malformed copy never got a decision and cannot preempt the real one.
        let repeated = earlier.iter().any(|(_, other)| same(other))
            || state.statements.iter().any(|other| {
                other.position < record.position
                    && matches!(
                        other.state,
                        StatementState::Vetoed
                            | StatementState::Deadlocked
                            | StatementState::Suspect
                    )
                    && same(other)
            });
        let refused = if repeated {
            Some(Outcome::CasConflict)
        } else {
            match body {
                ControllerStatementBody::ConsentSealed(_) => {
                    waits = true;
                    continue;
                }
                ControllerStatementBody::ConsentReset { follows, manifest } => {
                    // Another statement may have come before it that this device has not read.
                    if !journal_known(ctx, principal, record, *at)? {
                        waits = true;
                        continue;
                    }
                    let overtaken = earlier
                        .iter()
                        .any(|(_, earlier)| earlier.position > record.position);
                    if overtaken || *follows != last_consent(ctx, principal, Some(record.position))?
                    {
                        Some(Outcome::CasConflict)
                    } else {
                        let statement = &record.statement;
                        let started = refused(crate::governance::start_anew(
                            ctx,
                            statement,
                            manifest,
                            record.position,
                            record.sequenced_at,
                        ));
                        if started.is_none() {
                            void_through = record.position;
                            waits = false;
                        }
                        started
                    }
                }
                _ if waits && !apart => continue,
                _ => {
                    let result = refused(crate::governance::apply_effect(ctx, &record.statement));
                    // Undo advances the version. Never restore stale permissions,
                    // but a newly readable refusal still narrows the floor.
                    if result == Some(Outcome::CasConflict)
                        && record.position < undone
                        && let Some(next) = body.next_manifest()
                        && next.principal == principal
                    {
                        crate::governance::restore_refusals(ctx, next)?;
                    }
                    result
                }
            }
        };
        if awaits_input(&refused) {
            waits |= !apart;
            continue;
        }
        ctx.tx
            .put(kind::IDENTITY_EFFECT, &record.digest, &refused)?;
    }
    Ok(())
}

/// Whether this device has read all of its own journal that decides whether `record` counts, which
/// came into effect `at`: everything before it, and, where it waited out a window, what was journaled
/// meanwhile.
fn journal_known(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    record: &StatementRecord,
    at: Timestamp,
) -> Result<bool> {
    let read_at = completed_at(ctx, principal)?;
    if at > record.sequenced_at && read_at.is_none_or(|read_at| read_at < at) {
        return Ok(false);
    }
    let through = read_through(ctx, principal)?;
    let held: std::collections::BTreeSet<_> = entries(ctx.tx, principal, true)?
        .into_iter()
        .map(|entry| entry.position)
        .collect();
    Ok((through.saturating_add(1)..record.position).all(|position| held.contains(&position)))
}

/// The digest of the last consent statement in this principal's own journal, whatever it says and
/// whatever became of it, before position `before` where one is given. It is what a
/// [`ControllerStatementBody::ConsentReset`] has to name.
pub(crate) fn last_consent(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    before: Option<u64>,
) -> Result<Option<[u8; 32]>> {
    let last = entries(ctx.tx, principal, true)?
        .into_iter()
        .rev()
        .filter(|entry| before.is_none_or(|before| entry.position < before))
        .find_map(|entry| match entry.event {
            IdentityEvent::Statement(statement) if statement.statement.body.is_consent_change() => {
                Some(statement)
            }
            _ => None,
        });
    Ok(last.map(|statement| statement.digest()).transpose()?)
}

/// Whether a consent statement in effect cannot be read on this device yet, so that the version it
/// holds is not the one in force.
pub(crate) fn unread(ctx: &Ctx<'_>, state: &IdentityState) -> Result<bool> {
    Ok(!unread_ids(ctx, state)?.is_empty())
}

fn unread_ids(ctx: &Ctx<'_>, state: &IdentityState) -> Result<Vec<ProposalId>> {
    let (standing, _) = resets(ctx, state)?;
    let mut ids = Vec::new();
    for (_, record) in consent_in_effect(state) {
        if record.position > standing
            && matches!(
                record.statement.statement.body.opened(),
                ControllerStatementBody::ConsentSealed(_)
            )
            && !ctx.tx.exists(kind::IDENTITY_EFFECT, &record.digest)?
        {
            ids.push(proposal_id(&record.digest));
        }
    }
    Ok(ids)
}

/// The last entry of this endpoint's own identity journal it holds.
pub(crate) fn last_position(ctx: &Ctx<'_>) -> Result<u64> {
    let entries = entries(ctx.tx, ctx.principal()?, true)?;
    Ok(entries.last().map_or(0, |entry| entry.position))
}

/// As the org identity authority of `principal`, another principal than this endpoint's own,
/// whose journal it read: the principal's identity state, with the external-key role bindings
/// its journal installed, renewed and revoked applied here as its own devices apply them, so the
/// authority evaluates its controller statements and publishes its bindings in KT from the same
/// inputs (§4.11). The other local effects of its statements are its devices' own.
pub(crate) fn settle_peer(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<IdentityState> {
    let mut state = state_of(ctx, principal)?;
    for _ in 0..4 {
        let mut changed = false;
        for record in &state.statements {
            if matches!(record.state, StatementState::Applied { .. })
                && matches!(
                    record.statement.statement.body,
                    ControllerStatementBody::RoleBinding(_)
                )
                && !ctx.tx.exists(kind::IDENTITY_EFFECT, &record.digest)?
            {
                let refused = crate::identity_bindings::install_authorized(ctx, &record.statement)
                    .err()
                    .map(|error| rtk_types::HasOutcome::outcome(&error));
                match &refused {
                    // Its input has not reached this endpoint yet: tried again on a later call.
                    Some(Outcome::NotFound | Outcome::PolicyInputStale) => continue,
                    Some(outcome) => {
                        note!(
                            Refused,
                            Step::Admission,
                            "a principal's role binding could not be installed",
                            principal,
                            outcome
                        );
                    }
                    None => changed = true,
                }
                ctx.tx
                    .put(kind::IDENTITY_EFFECT, &record.digest, &refused)?;
            }
        }
        changed |= crate::identity_bindings::apply_journaled_revocations(ctx, principal, &state)?;
        if !changed {
            break;
        }
        state = state_of(ctx, principal)?;
    }
    Ok(state)
}

/// The identity records of `principal`'s journal held here, with their sequencing times: this
/// endpoint's own journal for its own principal (`own`), the entries read or received for any
/// other.
pub(crate) fn journal_records(
    tx: &Tx<'_>,
    principal: PrincipalId,
    own: bool,
) -> Result<Vec<(Timestamp, IdentityRecord)>> {
    Ok(entries(tx, principal, own)?
        .into_iter()
        .filter_map(|entry| match entry.event {
            IdentityEvent::Record(record) => Some((entry.sequenced_at, record)),
            IdentityEvent::Statement(_) | IdentityEvent::ControllerVeto(_) => None,
        })
        .collect())
}

/// The position through which this endpoint has read `principal`'s identity journal in order
/// from its sequencer: its own principal's, or another's as its identity authority or a member
/// of its spaces. Entries beyond it may have arrived ahead of earlier ones it does not hold yet.
pub(crate) fn read_through(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<u64> {
    read_through_in(ctx.tx, principal, is_own(ctx, principal)?)
}

/// Whether `principal` is this device's own. An endpoint that belongs to nobody yet has none.
pub(crate) fn is_own(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<bool> {
    Ok(ctx.tx.exists(kind::SINGLETON, crate::endpoint::IDENTITY)?
        && principal == ctx.principal()?)
}

/// [`read_through`], for this endpoint's own principal (`own`) or another.
fn read_through_in(tx: &Tx<'_>, principal: PrincipalId, own: bool) -> Result<u64> {
    Ok(if own {
        tx.get::<u64>(kind::SINGLETON, CURSOR)?
    } else {
        tx.get::<u64>(kind::AUTHORITY_CURSOR, principal.as_bytes())?
    }
    .unwrap_or(0))
}

/// The controller set `principal`'s identity journal put in force, as it was last evaluated here,
/// and when it must be evaluated again: an open objection window ends then.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct InForce {
    set: rtk_proto::ControllerSet,
    until: Option<Timestamp>,
}

/// The controller set the identity journal of `principal` read here puts in force; `None` where
/// this endpoint holds no entry of it.
pub(crate) fn set_in_force(
    tx: &Tx<'_>,
    principal: PrincipalId,
) -> Result<Option<rtk_proto::ControllerSet>> {
    Ok(tx
        .get::<InForce>(IN_FORCE, principal.as_bytes())?
        .map(|held| held.set))
}

/// Keep the set in force of `principal` where its journal changed or an objection window ended.
pub(crate) fn keep_in_force(ctx: &Ctx<'_>, principal: PrincipalId, changed: bool) -> Result<()> {
    let held = ctx.tx.get::<InForce>(IN_FORCE, principal.as_bytes())?;
    if !changed
        && !held
            .as_ref()
            .is_some_and(|held| held.until.is_some_and(|until| ctx.now >= until))
    {
        return Ok(());
    }
    // A journal that cannot be evaluated now leaves the set it last put in force.
    // Controller sets and external role bindings come from the same
    // journal. A member checking an external signature needs both.
    let evaluated = if principal == ctx.principal()? {
        state_of(ctx, principal)
    } else {
        settle_peer(ctx, principal)
    };
    let Ok(state) = crate::receive::verdict(evaluated)? else {
        return Ok(());
    };
    crate::identity_ticket::discard_vetoed_grant(ctx, principal, &state)?;
    let Some(set) = state.controller_set else {
        return Ok(());
    };
    let until = state
        .statements
        .iter()
        .filter_map(|record| match &record.state {
            StatementState::Pending(change) => Some(change.window_ends),
            _ => None,
        })
        .chain(
            state
                .recoveries
                .iter()
                .filter_map(|record| match record.state {
                    RecoveryState::WindowOpen { until } => Some(until),
                    _ => None,
                }),
        )
        .min();
    ctx.tx
        .put(IN_FORCE, principal.as_bytes(), &InForce { set, until })
}

/// What `principal`'s journal read here says about where its controller keys and custodians are,
/// with its active devices (§12.9).
pub(crate) fn custody(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
) -> Result<(
    rtk_identity::CustodyRecords,
    std::collections::BTreeSet<rtk_types::DeviceId>,
)> {
    let own = principal == ctx.principal()?;
    let facts =
        crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let device_set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let root =
        crate::receive::verdict(crate::trust::root(ctx, facts.credential.statement.org))?.ok();
    let entries = entries(ctx.tx, principal, own)?;
    let records = rtk_identity::replay_custody(
        &entries,
        principal,
        &device_set,
        root.as_ref(),
        &facts.credential.statement.objection_windows,
        present(&entries, ctx.now),
    )?;
    Ok((records, device_set.active_devices().collect()))
}

/// The controller set in force for this principal.
pub(crate) fn current_controller_set(ctx: &Ctx<'_>) -> Result<rtk_proto::ControllerSet> {
    settle(ctx)?
        .controller_set
        .ok_or(SdkError::Outcome(Outcome::NotFound))
}

/// Whether `principal`'s high-risk rights are withheld from its `device` here (§4.6).
pub(crate) fn withholds_high_risk(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: rtk_types::DeviceId,
) -> Result<bool> {
    // A recovered identity whose announcement has not reached the sequencer has opened no
    // window yet.
    if ctx.principal()? == principal && crate::identity_recovery::unannounced(ctx)? {
        return Ok(true);
    }
    withheld_from(ctx.tx, &ctx.inner.trust, ctx.now, principal, device)
}

/// Refuse a high-risk action by this endpoint while its principal's recovery window is open,
/// or after the recovery that admitted this device was vetoed. The refusal says which, and until
/// when.
pub(crate) fn require_high_risk(ctx: &Ctx<'_>) -> Result<()> {
    let principal = ctx.principal()?;
    if !withholds_high_risk(ctx, principal, ctx.inner.device)? {
        return Ok(());
    }
    let until = held_recoveries(ctx.tx, &ctx.inner.trust, ctx.now, principal)?
        .iter()
        .filter_map(|record| match record.state {
            RecoveryState::WindowOpen { until } => Some(until),
            _ => None,
        })
        .max();
    let why = match until {
        Some(until) => crate::Withheld::Until(until),
        None if crate::identity_recovery::unannounced(ctx)? => crate::Withheld::Unannounced,
        None => crate::Withheld::Objected,
    };
    Err(SdkError::Withheld(why))
}

/// Refuse `right` while it is one of the high-risk rights §4.6 withholds from this device:
/// `invite`, `admit`, `declassify`, `secret:share` and spending (`spend`, `spend:<ledger>`).
pub(crate) fn require_right(ctx: &Ctx<'_>, right: &str) -> Result<()> {
    if matches!(
        right,
        "invite" | "admit" | "declassify" | "secret:share" | "spend"
    ) || right.starts_with("spend:")
    {
        require_high_risk(ctx)?;
    }
    Ok(())
}

/// Seal `body` under the domain control `name` into every operational space of this endpoint:
/// the ordinary message path every member of those spaces, and every other device of this
/// principal, receives. Members deduplicate what they already hold.
pub(crate) fn broadcast(ctx: &mut Ctx<'_>, name: &str, body: &[u8]) -> Result<()> {
    for record in crate::space::all(ctx.tx)? {
        if !record.is_operational() {
            continue;
        }
        crate::outbox::queue(
            ctx,
            crate::Compose::new(
                record.space,
                record.main_thread,
                Payload::Control(ControlPayload::Domain {
                    name: name.into(),
                    body: body.to_vec(),
                }),
            ),
        )?;
    }
    Ok(())
}

/// Seal one of this principal's journaled events into every operational space of this device
/// it has not reached from here yet, once per space: an event is broadcast to every space the
/// principal belongs to when it is proposed (§12.9), whichever path brought it to this device.
/// The space it arrived in already holds it.
fn deliver(ctx: &mut Ctx<'_>, notice: &IdentityNotice, arrived_in: Option<SpaceId>) -> Result<()> {
    let event = position_key(
        notice.receipt.statement.principal,
        notice.receipt.statement.position,
    );
    let mut body = None;
    for record in crate::space::all(ctx.tx)? {
        if !record.is_operational() {
            continue;
        }
        let key = [event.as_slice(), record.space.as_bytes()].concat();
        if ctx.tx.exists(kind::IDENTITY_DELIVERED, &key)? {
            continue;
        }
        if arrived_in != Some(record.space) {
            let body = match &body {
                Some(body) => body,
                None => body.insert(rtk_codec::to_vec(notice)?),
            };
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    record.space,
                    record.main_thread,
                    Payload::Control(ControlPayload::Domain {
                        name: IDENTITY_CONTROL.into(),
                        body: body.clone(),
                    }),
                ),
            )?;
        }
        ctx.tx.put(kind::IDENTITY_DELIVERED, &key, &())?;
    }
    Ok(())
}

/// Seal every event of this principal whose window is still open into the spaces of this
/// device it has not reached yet: a device that joins a space later (a device recovered after
/// every other was lost, readmitted to its principal's spaces) carries the events members there
/// must still see. Closed events are not relayed.
fn relay_open(ctx: &mut Ctx<'_>, state: &IdentityState) -> Result<()> {
    let principal = ctx.principal()?;
    let open = state
        .pending()
        .map(|record| record.position)
        .chain(state.recoveries.iter().filter_map(|record| {
            matches!(record.state, RecoveryState::WindowOpen { .. }).then_some(record.position)
        }))
        .collect::<Vec<_>>();
    for position in open {
        if let Some(notice) = ctx
            .tx
            .get::<IdentityNotice>(kind::IDENTITY_JOURNAL, &position_key(principal, position))?
        {
            deliver(ctx, &notice, None)?;
        }
    }
    Ok(())
}

/// Queue a change this device made to its principal's device set for the principal's journal.
pub(crate) fn journal_device_set(ctx: &Ctx<'_>, change: DeviceSetChange) -> Result<()> {
    let next = ctx
        .tx
        .get::<u64>(kind::SINGLETON, b"device-set-pending-next")?
        .unwrap_or(0);
    ctx.tx
        .put(kind::DEVICE_SET_PENDING, &next.to_be_bytes(), &change)?;
    ctx.tx.put(
        kind::SINGLETON,
        b"device-set-pending-next",
        &next.saturating_add(1),
    )
}

/// Record `notices` of `principal`'s journal, all of them before any of them is judged, and take on
/// what they say: the principal's devices, the controller set in force, and the declarations its org
/// made of the devices. The journal is read in order through `through`, before this read through
/// `after`. Returns which of them are new.
fn take_on(
    ctx: &mut Ctx<'_>,
    principal: PrincipalId,
    notices: &[IdentityNotice],
    (after, through): (u64, u64),
) -> Result<Vec<bool>> {
    let own = principal == ctx.principal()?;
    let store = if own {
        kind::IDENTITY_JOURNAL
    } else {
        kind::IDENTITY_NOTICE
    };
    let mut new = Vec::with_capacity(notices.len());
    for notice in notices {
        new.push(record(ctx.tx, store, notice)?);
        if let Ok(Some(IdentityEvent::Record(IdentityRecord::DeviceSet(
            DeviceSetChange::Removed { removal, .. },
        )))) = IdentityEvent::from_authority(&notice.event)
        {
            let at = notice.receipt.statement.sequenced_at;
            if removal_receipt(ctx.tx, &removal)?.is_none_or(|held| at < held) {
                ctx.tx
                    .put(REMOVAL_RECEIPT, &rtk_codec::to_vec(&removal)?, &at)?;
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Journal,
                    "dated device removal by signed journal receipt",
                    principal,
                    device = removal.statement.device,
                    at
                );
            }
        }
    }
    let fresh: Vec<_> = (notices.iter().zip(&new))
        .filter(|(_, new)| **new)
        .filter_map(|(notice, _)| IdentityEvent::from_authority(&notice.event).ok()?)
        .collect();
    crate::credential_renewal::settle_due(ctx, principal)?;
    // An entry heard of before it was read counts in its place from now on.
    let read = |entry: &JournaledIdentity| (after + 1..=through).contains(&entry.position);
    if fresh.iter().any(crate::device_history::decides)
        || !crate::device_history::derived(ctx, principal)?
        || after < through && entries(ctx.tx, principal, own)?.iter().any(read)
    {
        crate::device_history::derive(ctx, principal, through, Vec::new())?;
    }
    if !fresh.is_empty() {
        keep_in_force(ctx, principal, true)?;
        crate::secret_audit::retry(ctx, principal)?;
    }
    for event in &fresh {
        if let IdentityEvent::Record(record) = event {
            crate::declaration::learn(ctx, record)?;
        }
    }
    Ok(new)
}

/// [`take_on`] one entry that this endpoint did not read in its place. Whether it is new.
fn take_on_one(ctx: &mut Ctx<'_>, principal: PrincipalId, notice: &IdentityNotice) -> Result<bool> {
    let through = read_through(ctx, principal)?;
    let new = take_on(
        ctx,
        principal,
        std::slice::from_ref(notice),
        (through, through),
    )?;
    Ok(new.contains(&true))
}

/// Check that `notice` is an entry of this principal's own journal.
fn verify_own(ctx: &Ctx<'_>, notice: &IdentityNotice) -> Result<PrincipalId> {
    verify(ctx, notice)?;
    let principal = ctx.principal()?;
    if notice.receipt.statement.principal != principal {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(principal)
}

/// Record and broadcast one of this principal's journaled events.
fn accept_own(ctx: &mut Ctx<'_>, notice: &IdentityNotice) -> Result<bool> {
    let principal = verify_own(ctx, notice)?;
    let new = take_on_one(ctx, principal, notice)?;
    deliver(ctx, notice, None)?;
    Ok(new)
}

/// A sealed identity notice delivered in `space` by a device of `sender`.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let notice: IdentityNotice = rtk_codec::from_slice_with_limits(bytes, NOTICE_LIMITS)?;
    verify(ctx, &notice)?;
    // Only a principal's own devices broadcast its identity events.
    if notice.receipt.statement.principal != sender {
        return Err(Outcome::PolicyDenied.into());
    }
    let new = take_on_one(ctx, sender, &notice)?;
    if sender == ctx.principal()? {
        if new {
            settle(ctx)?;
        }
        // This device carries it on into its other spaces at once, without waiting to read
        // the journal itself.
        return deliver(ctx, &notice, Some(space));
    }
    Ok(())
}

/// The digest of a pending statement or open recovery event shown under `proposal`.
fn target_of(state: &IdentityState, proposal: ProposalId) -> Result<[u8; 32]> {
    state
        .pending()
        .map(|record| record.digest)
        .chain(state.recoveries.iter().filter_map(|record| {
            matches!(record.state, RecoveryState::WindowOpen { .. })
                .then(|| record.event.as_ref()?.digest().ok())
                .flatten()
        }))
        .find(|digest| proposal_id(digest) == proposal)
        .ok_or(SdkError::Outcome(Outcome::NotFound))
}

/// The replay inputs for this endpoint's view of `principal`, with `extra` appended after the
/// journal entries held here.
fn replay(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    own: bool,
    extra: Option<&IdentityEvent>,
) -> Result<IdentityState> {
    let facts =
        crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let device_set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let root =
        crate::receive::verdict(crate::trust::root(ctx, facts.credential.statement.org))?.ok();
    let mut entries = entries(ctx.tx, principal, own)?;
    if let Some(event) = extra {
        let last = entries.last();
        if last.is_some_and(|entry| entry.sequenced_at.is_ahead_of(ctx.now)) {
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Journal,
                "trial follows the last journal position without adopting its future date",
                principal
            );
        }
        entries.push(JournaledIdentity {
            position: last.map_or(1, |entry| entry.position.saturating_add(1)),
            sequenced_at: present(&entries, ctx.now),
            event: event.clone(),
        });
    }
    // A signed end-of-log read can be newer than the last entry on a
    // quiet journal. Give it the same bounded lead as a signed receipt.
    let now = present(&entries, ctx.now);
    let now = completed_at(ctx, principal)?
        .filter(|at| !at.is_ahead_of(ctx.now))
        .map_or(now, |read| now.max(read));
    let through = read_through(ctx, principal)?;
    let trust = &ctx.inner.trust;
    let shown =
        crate::identity_recovery::with_waiting(ctx.tx, trust, ctx.now, &facts, &entries, through)?;
    let trace = ctx.inner.trace.get();
    let verifier = ctx.inner.webauthn();
    let listening = trace.map(|_| crate::controller_trace::Listening::new(verifier));
    let verifier = Some(match &listening {
        Some(listening) => listening as &dyn rtk_identity::WebAuthnVerifier,
        None => verifier,
    });
    // Only a principal with a controller set has statements that a binding could count for.
    let (bindings, recorded) = match facts.credential.statement.controller_set {
        Some(_) => (
            crate::identity_bindings::live_with(ctx, principal, verifier)?,
            crate::identity_bindings::recorded_revocations(ctx, principal, &entries)?,
        ),
        None => Default::default(),
    };
    let kt_head_at = crate::facts::marks(ctx.tx)?
        .kt_at
        .unwrap_or(Timestamp::from_millis(0));
    let evidence = Evidence {
        facts: &facts,
        device_set: &device_set,
        waiting: shown.as_ref().map(|(_, set)| set),
        root: root.as_ref(),
        entries: &entries,
        bindings: &bindings,
        recorded: &recorded,
        kt_head_at,
        kt_max_staleness: ctx.bounds()?.kt_max_staleness(),
        now,
        read: rtk_identity::JournalPoint {
            position: through,
            at: completed_at(ctx, principal)?.unwrap_or(Timestamp::from_millis(0)),
        },
        verifier,
    };
    let state = decide(&evidence);
    if let Some(sink) = trace {
        use crate::controller_trace::{Input, MACHINE, encode};
        let input = Input {
            waiting: shown.as_ref().map(|(facts, _)| facts.clone()),
            root: root.clone(),
            behind: crate::trust::root_behind(
                ctx.tx,
                trust,
                facts.credential.statement.org,
                &facts.authority,
            )
            .ok(),
            entries: entries
                .iter()
                .map(JournaledIdentity::recorded)
                .collect::<core::result::Result<_, _>>()?,
            bindings: match facts.credential.statement.controller_set {
                Some(_) => crate::identity_bindings::held(ctx, principal)?,
                None => Vec::new(),
            },
            recorded: recorded.clone(),
            kt_head_at,
            kt_max_staleness: evidence.kt_max_staleness,
            now,
            read: evidence.read,
            assertions: listening.map(crate::controller_trace::Listening::heard),
            facts: facts.clone(),
        };
        sink.record(rtk_env::TraceRecord::new(
            MACHINE,
            rtk_codec::to_vec(&input).unwrap_or_default(),
            encode(&state).unwrap_or_default(),
            ctx.now,
        ));
    }
    state
}

/// All that says who controls a principal and what became of each statement of its journal.
pub(crate) struct Evidence<'a> {
    pub facts: &'a crate::PrincipalFacts,
    pub device_set: &'a rtk_identity::DeviceSet,
    /// The set with a recovery that nobody let in yet.
    pub waiting: Option<&'a rtk_identity::DeviceSet>,
    pub root: Option<&'a rtk_identity::OrgRoot>,
    pub entries: &'a [JournaledIdentity],
    pub bindings: &'a [rtk_identity::ExternalRoleBinding],
    pub recorded: &'a [u64],
    pub kt_head_at: Timestamp,
    pub kt_max_staleness: rtk_types::DurationMs,
    pub now: Timestamp,
    pub read: rtk_identity::JournalPoint,
    pub verifier: Option<&'a dyn rtk_identity::WebAuthnVerifier>,
}

/// The decision itself, which reads no store and no clock, so that a trace of it can be decided again.
pub(crate) fn decide(evidence: &Evidence<'_>) -> Result<IdentityState> {
    let credential = &evidence.facts.credential.statement;
    let recoveries = |device_set: &rtk_identity::DeviceSet| {
        rtk_identity::replay_recoveries(
            evidence.entries,
            credential.principal_id,
            device_set,
            evidence.root,
            &credential.objection_windows,
            evidence.now,
        )
    };
    // A principal whose credential carries no controller set (§4.1 attaches one for agents and
    // services) has no controller statement in effect: its recovery events, their vetoes and
    // its device-set changes are what its journal decides, by the recovery evaluator alone.
    let Some(initial) = credential.controller_set.as_ref() else {
        return Ok(IdentityState {
            controller_status: None,
            bindings: Vec::new(),
            controller_set: None,
            history: Vec::new(),
            statements: Vec::new(),
            recoveries: recoveries(evidence.waiting.unwrap_or(evidence.device_set))?,
            revocations: Vec::new(),
            contests: Vec::new(),
            void_codes: Vec::new(),
        });
    };
    let suspect = crate::identity_bindings::suspects(evidence.bindings)?;
    let cx = IdentityContext {
        owner: credential.principal_id,
        initial_set: initial,
        device_set: evidence.device_set,
        root: evidence.root,
        bindings: evidence.bindings,
        kt_head_at: evidence.kt_head_at,
        kt_max_staleness: evidence.kt_max_staleness,
        windows: &credential.objection_windows,
        suspect: &suspect,
        recorded: evidence.recorded,
        verifier: evidence.verifier,
    };
    let mut state =
        rtk_identity::replay_observed_identity(evidence.entries, &cx, evidence.now, evidence.read)?;
    // One that waits is shown, and decides nothing about the controllers yet.
    if let Some(waiting) = evidence.waiting {
        state.recoveries = recoveries(waiting)?;
    }
    Ok(state)
}

/// Dry-run a candidate event at `ctx.now` against this principal's journal, so a statement the
/// evaluators would refuse is refused before it is journaled.
fn dry_run(ctx: &Ctx<'_>, event: &IdentityEvent) -> Result<IdentityState> {
    replay(ctx, ctx.principal()?, true, Some(event))
}

/// The order one maintenance round reads the other principals' journals in: principal order,
/// from the first principal after `from`, the last one the previous round read, around to it.
fn member_turns<T>(
    members: BTreeMap<PrincipalId, T>,
    from: Option<PrincipalId>,
) -> VecDeque<(PrincipalId, T)> {
    let (before, after): (Vec<_>, Vec<_>) = members
        .into_iter()
        .partition(|(principal, _)| from.is_none_or(|from| *principal <= from));
    after.into_iter().chain(before).collect()
}

fn member_reads(ctx: &mut Ctx<'_>) -> Result<VecDeque<MemberRead>> {
    let own = ctx.principal()?;
    let mut members = BTreeMap::<_, BTreeSet<Route>>::new();
    for record in crate::space::all(ctx.tx)? {
        if !record.is_operational() {
            continue;
        }
        let partner = crate::sequencer::partner(ctx.tx, record.space)?.is_some();
        for member in crate::space::roster(ctx, record.space)? {
            if member.principal != own {
                members
                    .entry(member.principal)
                    .or_default()
                    .insert((partner, record.space));
            }
        }
    }
    let from = ctx.tx.get(kind::SINGLETON, MEMBER_NEXT)?;
    let mut reads = VecDeque::new();
    for (principal, routes) in member_turns(members, from)
        .into_iter()
        .take(MEMBER_READ_PAGES)
    {
        let Some(&first) = routes.first() else {
            continue;
        };
        let had_home = !first.0;
        let hint = ctx
            .tx
            .get::<(bool, Route)>(MEMBER_ROUTE, principal.as_bytes())?;
        let route = hint
            .filter(|(local, _)| *local || !had_home)
            .and_then(|(_, next)| routes.range(next..).next().copied())
            .unwrap_or(first);
        let successor = routes
            .range((std::ops::Bound::Excluded(route), std::ops::Bound::Unbounded))
            .next()
            .copied()
            .unwrap_or(first);
        let direct =
            !route.0 && journal_key(ctx, principal).is_ok_and(|key| key == ctx.inner.trust.broker);
        reads.push_back(MemberRead {
            principal,
            route,
            successor,
            had_home,
            direct,
            spaces: routes.into_iter().map(|(_, space)| space).collect(),
            reading: None,
        });
    }
    Ok(reads)
}

/// The result of a statement as the replay decided it.
fn write_of(state: &IdentityState, digest: [u8; 32]) -> Result<ControllerWrite> {
    let record = state
        .statements
        .iter()
        .rev()
        .find(|record| record.digest == digest)
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    match &record.state {
        StatementState::Applied { .. } => Ok(ControllerWrite::Applied),
        StatementState::Pending(change) => Ok(ControllerWrite::Pending(change.clone())),
        StatementState::Vetoed => Ok(ControllerWrite::Vetoed),
        StatementState::Deadlocked => Ok(ControllerWrite::Contested),
        StatementState::Suspect => Err(Outcome::PolicyDenied.into()),
        StatementState::Refused(error) => Err(SdkError::Identity(error.clone())),
    }
}

/// Whether the target of a veto stopped in the replay.
fn stopped(state: &IdentityState, target: [u8; 32]) -> bool {
    state.statements.iter().any(|record| {
        record.digest == target
            && matches!(
                record.state,
                StatementState::Vetoed | StatementState::Deadlocked
            )
    }) || state.recoveries.iter().any(|record| {
        record.state == RecoveryState::Vetoed
            && record
                .event
                .as_ref()
                .and_then(|event| event.digest().ok())
                .is_some_and(|digest| digest == target)
    })
}

/// Refuse a binding revocation whose proof the replay did not find authorizes it at its
/// journal position (§4.11): its journal receipt would grant it nothing.
fn authorized(
    state: &IdentityState,
    proof: &rtk_identity::BindingRevocationProof,
    revocation: &rtk_identity::BindingRevocation,
) -> Result<()> {
    match state
        .revocations
        .iter()
        .rev()
        .find(|record| record.proof == *proof && record.revocation == *revocation)
        .map(|record| &record.state)
    {
        Some(rtk_identity::RevocationState::Authorized) => Ok(()),
        Some(rtk_identity::RevocationState::Refused(error)) => {
            Err(SdkError::Identity(error.clone()))
        }
        Some(rtk_identity::RevocationState::Unbound) | None => Err(Outcome::NotFound.into()),
    }
}

/// Refuse a binding revocation of this principal that its proof would not authorize if it were
/// journaled now, so nothing is submitted for it that its journal would not honor.
pub(crate) fn require_authorized_revocation(
    ctx: &Ctx<'_>,
    proof: &rtk_identity::BindingRevocationProof,
    revocation: &rtk_identity::BindingRevocation,
) -> Result<()> {
    let state = dry_run(
        ctx,
        &IdentityEvent::Record(IdentityRecord::BindingRevocation {
            proof: proof.clone(),
            revocation: revocation.clone(),
        }),
    )?;
    authorized(&state, proof, revocation)
}

/// This device's statement about itself for `principal`, with each of `keys` signing that it is
/// held here.
fn standing(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    host: rtk_identity::HostMark,
    classes: Option<rtk_identity::DeviceClasses>,
    keys: &[rtk_crypto::SigningKey],
) -> Result<Signed<rtk_identity::DeviceStanding>> {
    let device = ctx.inner.device;
    let controllers = keys
        .iter()
        .map(|key| {
            Signed::sign(
                rtk_identity::ControllerHolding {
                    principal,
                    device,
                    key: key.verifying_key(),
                },
                key,
            )
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(Signed::sign(
        rtk_identity::DeviceStanding {
            principal,
            device,
            host,
            serves_agents: classes.is_some(),
            controllers,
            classes: classes
                .map(|classes| Signed::sign(classes, ctx.inner.keys().signing()))
                .transpose()?,
            at: ctx.now,
        },
        ctx.inner.keys().signing(),
    )?)
}

/// What a controller statement says, where `event` is one.
fn statement_body(event: &IdentityEvent) -> Option<&ControllerStatementBody> {
    match event {
        IdentityEvent::Statement(statement) => Some(&statement.statement.body),
        _ => None,
    }
}

/// What an identity submission is.
enum Submission {
    Statement([u8; 32]),
    Veto([u8; 32]),
    Record,
}

impl Endpoint {
    /// Where the reveal `decision` names stands, by this principal's journal read to its end now.
    pub async fn reveal_standing(
        &self,
        client: &BrokerClient,
        decision: [u8; 32],
    ) -> Result<RevealStanding> {
        self.sync_identity(client).await?;
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let same = |body: &ControllerStatementBody| {
                matches!(body, ControllerStatementBody::RevealAllow { decision: of, .. } if *of == decision)
            };
            if !applied(ctx, principal, same)?.is_empty() {
                return Ok(RevealStanding::Settled);
            }
            let state = state_of(ctx, principal)?;
            let last = state
                .statements
                .iter()
                .rfind(|record| same(&record.statement.statement.body));
            Ok(match last.map(|record| &record.state) {
                None => RevealStanding::Unasked,
                Some(StatementState::Pending(change)) => RevealStanding::Waits(change.window_ends),
                Some(StatementState::Applied { at }) => RevealStanding::Waits(*at),
                Some(_) => RevealStanding::Stopped,
            })
        })
        .await
    }

    /// Whether a reveal of `secret` waits for objections, or can be carried out since, as far as this
    /// device read the principal's journal.
    pub async fn reveal_waits(&self, secret: rtk_types::SecretHandleId) -> Result<bool> {
        self.run(move |ctx| {
            let state = state_of(ctx, ctx.principal()?)?;
            Ok(state.statements.iter().any(|record| {
                matches!(record.statement.statement.body, ControllerStatementBody::RevealAllow { secret: of, .. } if of == secret)
                    && match &record.state {
                        StatementState::Pending(_) => true,
                        StatementState::Applied { at } => {
                            ctx.now < at.saturating_add(rtk_types::defaults::SETTLED_REVEAL_LIFETIME)
                        }
                        _ => false,
                    }
            }))
        })
        .await
    }

    /// Journal one of this principal's identity events at its sequencer, record the receipt
    /// and broadcast the event into every space it belongs to. The event must already be what
    /// the caller means: the dry run refuses what the evaluators would refuse. `access` is this
    /// device's as the principal's identity authority, for what no other device may journal.
    async fn submit_identity(
        &self,
        client: &BrokerClient,
        event: IdentityEvent,
        submission: Submission,
        access: Option<AuthorityAccess>,
    ) -> Result<IdentityState> {
        let authority = event.to_authority()?;
        let check = event.clone();
        let submitted = self
            .run(move |ctx| {
                if check.principal() != ctx.principal()? {
                    return Err(SdkError::Outcome(Outcome::NotAdmitted));
                }
                let known = match submission {
                    Submission::Statement(digest) => state_of(ctx, ctx.principal()?)?
                        .statements
                        .iter()
                        .any(|record| record.digest == digest),
                    _ => false,
                };
                let state = dry_run(ctx, &check)?;
                match submission {
                    Submission::Statement(digest) => {
                        write_of(&state, digest)?;
                        let body = statement_body(&check);
                        if body.is_some_and(|body| {
                            body.is_consent_change()
                                && !matches!(
                                    body.opened(),
                                    ControllerStatementBody::ConsentReset { .. }
                                        | ControllerStatementBody::DerivativeRelax { .. }
                                        | ControllerStatementBody::DerivativeLoosen { .. }
                                        | ControllerStatementBody::LiftThread { .. }
                                )
                        }) && unread(ctx, &settle(ctx)?)?
                        {
                            return Err(SdkError::Consent(crate::ConsentRefused::Unread {
                                follows: last_consent(ctx, ctx.principal()?, None)?,
                            }));
                        }
                        if let IdentityEvent::Statement(statement) = &check {
                            crate::governance::check_effect(ctx, statement)?;
                            // One that another device journaled was made from that device's
                            // version, whoever submits it here again.
                            if !known {
                                let body = &statement.statement.body;
                                crate::consent_review::submitted_here(ctx, digest, body)?;
                            }
                            crate::openings::learn(ctx, statement)?;
                        }
                    }
                    Submission::Veto(target) if !stopped(&state, target) => {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    Submission::Veto(_) => {}
                    Submission::Record => {
                        if let IdentityEvent::Record(IdentityRecord::BindingRevocation {
                            proof,
                            revocation,
                        }) = &check
                        {
                            authorized(&state, proof, revocation)?;
                        }
                    }
                }
                Ok(())
            })
            .await;
        submitted?;
        let receipt: IdentityReceipt = client
            .request(
                &IdentitySubmit {
                    event: authority.clone(),
                    authority: access,
                },
                SUBMIT_TIMEOUT,
            )
            .await?;
        self.run_changed(move |ctx| {
            accept_own(
                ctx,
                &IdentityNotice {
                    receipt: receipt.receipt,
                    event: authority,
                },
            )?;
            settle(ctx)
        })
        .await
    }

    /// Submit a controller statement (§12.9, F1). A controller-set change, and a high-risk
    /// statement signed by fewer than two keys, is journaled at the principal's sequencer and
    /// broadcast when proposed; it takes effect at once on path 1, or after an unvetoed objection
    /// window measured from the sequencer's time. A veto is journaled the same way and must stop
    /// its target. Routine statements apply at this endpoint at once.
    pub async fn submit_controller_statement(
        &self,
        client: &BrokerClient,
        statement: SignedControllerStatement,
    ) -> Result<ControllerWrite> {
        let digest = statement.digest()?;
        match &statement.statement.body {
            ControllerStatementBody::Veto { change } => {
                let target = *change;
                self.submit_identity(
                    client,
                    IdentityEvent::ControllerVeto(statement),
                    Submission::Veto(target),
                    None,
                )
                .await?;
                Ok(ControllerWrite::Applied)
            }
            body if rtk_identity::statement_risk(&statement.statement)
                == rtk_identity::StatementRisk::Routine
                && !matches!(body, ControllerStatementBody::ControllerChange { .. }) =>
            {
                self.apply_controller_statement(statement).await
            }
            body if body.is_consent_change() => {
                self.submit_consent(client, statement, digest).await
            }
            body => {
                let answers = matches!(
                    body,
                    ControllerStatementBody::Approval { .. }
                        | ControllerStatementBody::DispatchAllow { .. }
                        | ControllerStatementBody::RevealAllow { .. }
                );
                let state = self
                    .submit_identity(
                        client,
                        IdentityEvent::Statement(statement),
                        Submission::Statement(digest),
                        None,
                    )
                    .await?;
                if answers {
                    // The receipt proves this position alone. Learn the prefix before answering.
                    return write_of(&self.sync_identity(client).await?, digest);
                }
                write_of(&state, digest)
            }
        }
    }

    /// Submit a statement about this principal's consent. The journal gets it sealed, and this
    /// principal's other devices hear in their note-to-self what it says.
    async fn submit_consent(
        &self,
        client: &BrokerClient,
        mut statement: SignedControllerStatement,
        digest: [u8; 32],
    ) -> Result<ControllerWrite> {
        if statement.statement.body.is_readable_consent() {
            return Err(SdkError::Consent(crate::ConsentRefused::Readable));
        }
        // Whether another device made it first is known only from the journal.
        self.sync_identity(client).await?;
        let (statement, known) = self
            .run_changed(move |ctx| {
                let state = state_of(ctx, ctx.principal()?)?;
                let journaled = state
                    .statements
                    .iter()
                    .any(|record| record.digest == digest);
                crate::openings::attach(ctx.tx, &mut statement)?;
                if statement == statement.closed() {
                    return Err(SdkError::Consent(crate::ConsentRefused::Closed));
                }
                // The journal already decided this statement. Its opening
                // may have arrived in a note just before this submission.
                // In either case return its own effect, even when another
                // unread statement would prevent a new submission.
                if journaled {
                    crate::openings::learn(ctx, &statement)?;
                    return Ok((statement, Some(write_of(&settle(ctx)?, digest)?)));
                }
                Ok((statement, None))
            })
            .await?;
        let write = if let Some(known) = known {
            self.reconsider_airlock().await;
            known
        } else {
            let event = IdentityEvent::Statement(statement);
            let submission = Submission::Statement(digest);
            let submitted = self
                .submit_identity(client, event, submission, None)
                .await?;
            write_of(&submitted, digest)?
        };
        if write != ControllerWrite::Applied {
            return Ok(write);
        }
        let effect = async || {
            self.run(move |ctx| {
                let effect = ctx
                    .tx
                    .get::<Option<Outcome>>(kind::IDENTITY_EFFECT, &digest)?;
                if effect.is_none() {
                    let state = state_of(ctx, ctx.principal()?)?;
                    let (standing, _) = resets(ctx, &state)?;
                    if state
                        .statements
                        .iter()
                        .any(|r| r.digest == digest && r.position < standing)
                    {
                        return Ok(Some(Some(Outcome::CasConflict)));
                    }
                }
                Ok(effect)
            })
            .await
        };
        // Another device's entry can have come between, and what it was decides whether this counts.
        if effect().await?.is_none() {
            self.sync_identity(client).await?;
        }
        match effect().await? {
            Some(Some(refused)) => Err(refused.into()),
            _ => Ok(write),
        }
    }

    /// What a [`ControllerStatementBody::ConsentReset`] that is signed now names: the digest of the
    /// last consent statement in this principal's journal, as far as this device has read it.
    pub async fn last_consent_statement(&self) -> Result<Option<[u8; 32]>> {
        self.run(|ctx| last_consent(ctx, ctx.principal()?, None))
            .await
    }

    /// Veto, as this device of the principal, the pending statement or open recovery event shown
    /// under `proposal` (§4.6, §12.9). A device veto needs no controller key.
    pub async fn veto_as_device(&self, client: &BrokerClient, proposal: ProposalId) -> Result<()> {
        let veto = self.objection(proposal).await?;
        let target = veto.statement.change;
        self.submit_identity(
            client,
            IdentityEvent::Record(IdentityRecord::DeviceVeto(veto)),
            Submission::Veto(target),
            None,
        )
        .await?;
        Ok(())
    }

    /// This device's signed veto of the pending change or open recovery shown under `proposal`.
    pub async fn objection(&self, proposal: ProposalId) -> Result<Signed<DeviceControllerVeto>> {
        self.run(move |ctx| {
            let target = target_of(&settle(ctx)?, proposal)?;
            Ok(Signed::sign(
                DeviceControllerVeto {
                    signer: ctx.inner.keys().verifying_key(),
                    principal: ctx.principal()?,
                    change: target,
                },
                ctx.inner.keys().signing(),
            )?)
        })
        .await
    }

    /// Journal an identity record signed elsewhere: a recovery-signer veto signed by the native
    /// recovery client, an identity-authority veto, or a device's replacement (§4.6, §12.9). A
    /// recovery by code goes through [`Self::authority_submit`]; from the recovered device the broker
    /// takes again only what the authority journaled.
    pub async fn submit_identity_record(
        &self,
        client: &BrokerClient,
        record: IdentityRecord,
    ) -> Result<IdentityState> {
        self.submit_record(client, record, None).await
    }

    /// Journal `record` and read this principal's journal then, so that what stands before it there
    /// counts before it here as well. [`Self::submit_identity_record`] goes by its own entry at once.
    pub(crate) async fn submit_in_order(
        &self,
        client: &BrokerClient,
        record: IdentityRecord,
    ) -> Result<()> {
        let event = IdentityEvent::Record(record).to_authority()?;
        let authority = None;
        let _: IdentityReceipt = client
            .request(&IdentitySubmit { event, authority }, SUBMIT_TIMEOUT)
            .await?;
        self.sync_identity(client).await.map(|_| ())
    }

    async fn submit_record(
        &self,
        client: &BrokerClient,
        record: IdentityRecord,
        access: Option<AuthorityAccess>,
    ) -> Result<IdentityState> {
        let submission = match record.target() {
            Some(target) => Submission::Veto(target),
            None => Submission::Record,
        };
        self.submit_identity(client, IdentityEvent::Record(record), submission, access)
            .await
    }

    /// Journal what this device, which serves agents, states about itself (§12.6, §12.9): the
    /// machine it runs on, its classes, and the controller keys it holds, each signing for it.
    /// Only the keys of the principal's set in force are stated. Without `classes` those it stated
    /// last stand. Stating what is already journaled changes nothing.
    pub async fn state_standing(
        &self,
        client: &BrokerClient,
        host: rtk_identity::HostMark,
        classes: Option<rtk_identity::DeviceClasses>,
        keys: Vec<rtk_crypto::SigningKey>,
    ) -> Result<()> {
        let record = self
            .run(move |ctx| {
                let principal = ctx.principal()?;
                let Some(set) = state_of(ctx, principal)?.controller_set else {
                    return Ok(None);
                };
                let keys: Vec<_> = keys
                    .into_iter()
                    .filter(|key| {
                        set.keys()
                            .contains(&rtk_proto::KeyMaterial::Ed25519(key.verifying_key()))
                    })
                    .collect();
                let (records, _) = custody(ctx, principal)?;
                let held = records.latest(ctx.inner.device);
                let classes = classes.or_else(|| Some(held?.classes.as_ref()?.statement.clone()));
                let standing = standing(ctx, principal, host, classes, &keys)?;
                Ok(held
                    .is_none_or(|held| !standing.statement.same_as(held))
                    .then_some(IdentityRecord::DeviceStanding(standing)))
            })
            .await?;
        if let Some(record) = record {
            self.submit_identity_record(client, record).await?;
        }
        Ok(())
    }

    /// What this device states about itself before it belongs to `principal`, for the device that
    /// links it to journal: the controller keys made here, which the set is to change to.
    pub async fn standing_for(
        &self,
        principal: PrincipalId,
        host: rtk_identity::HostMark,
        keys: Vec<rtk_crypto::SigningKey>,
    ) -> Result<Signed<rtk_identity::DeviceStanding>> {
        self.run(move |ctx| standing(ctx, principal, host, None, &keys))
            .await
    }

    /// Journal the custodian this device certified last ([`Self::certify_custodian`]), where the
    /// journal does not say it yet: the principal's identity authority publishes it in KT.
    pub async fn state_custodian(&self, client: &BrokerClient) -> Result<()> {
        let record = self
            .run(|ctx| {
                let Some(own) = crate::custodian_kt::own(ctx)? else {
                    return Ok(None);
                };
                let principal = ctx.principal()?;
                let statement = own.statement(principal);
                let (records, _) = custody(ctx, principal)?;
                if records.custodians.get(&ctx.inner.device) == Some(&statement) {
                    return Ok(None);
                }
                Ok(Some(IdentityRecord::Custodian(Signed::sign(
                    statement,
                    ctx.inner.keys().signing(),
                )?)))
            })
            .await?;
        if let Some(record) = record {
            self.submit_identity_record(client, record).await?;
        }
        Ok(())
    }

    /// Read a complete journal for an offline device (§4.6, §12.9). It needs the sequencer's
    /// proof of coverage as well as the individual receipts. Include the last, stationary page:
    /// a prefix ending at a page boundary is not a completed read.
    pub async fn identity_handover(
        &self,
        client: &BrokerClient,
        principal: PrincipalId,
        authority: Option<AuthorityAccess>,
    ) -> Result<Vec<IdentityLog>> {
        let key = self.run(move |ctx| journal_key(ctx, principal)).await?;
        let mut pages = Vec::new();
        let mut after = 0;
        for _ in 0..MAX_LOG_PAGES {
            let read = IdentityLogRead {
                principal,
                after,
                authority: authority.clone(),
                space: None,
                org: None,
            };
            let page: IdentityLog = client.request(&read, PAGE_TIMEOUT).await?;
            let (through, _, _) = checked(&key, principal, after, page.clone())?;
            pages.push(page);
            if through == after {
                self.run(move |ctx| {
                    if journal_key(ctx, principal)? != key
                        || read_through(ctx, principal)? > through
                    {
                        return Err(Outcome::PolicyInputStale.into());
                    }
                    Ok(())
                })
                .await?;
                return Ok(pages);
            }
            after = through;
        }
        Err(Outcome::CapabilityAbsent.into())
    }

    /// Install a signed reading from the beginning, in one transaction, using the same
    /// principal, broker, range and receipt checks as a connected device.
    pub async fn take_identity_handover(&self, pages: Vec<IdentityLog>) -> Result<()> {
        self.run_changed(move |ctx| {
            let principal = ctx.principal()?;
            let mut reading = Reading::begin(ctx, principal)?;
            let held = reading.after;
            reading.after = 0;
            reading.through = 0;
            let count = pages.len();
            if count == 0 || count > MAX_LOG_PAGES {
                return Err(Outcome::PolicyInputStale.into());
            }
            for (index, page) in pages.into_iter().enumerate() {
                let (through, notices, read_at) =
                    checked(&reading.key, principal, reading.through, page)?;
                if (through == reading.through) != (index + 1 == count) {
                    return Err(Outcome::PolicyInputStale.into());
                }
                reading.read_at = read_at;
                reading.through = through;
                reading.notices.extend(notices);
            }
            if reading.through < held {
                return Err(Outcome::PolicyInputStale.into());
            }
            crate::identity_recovery::announced_elsewhere(ctx, &reading.notices)?;
            reading.finish(ctx)?;
            settle(ctx).map(drop)
        })
        .await
    }

    /// The notices held here, apart from the devices' posture declarations. Individual
    /// receipts do not prove coverage. Use [`Self::identity_handover`] for offline installation.
    pub async fn identity_notices(&self) -> Result<Vec<IdentityNotice>> {
        let principal = self.run(|ctx| ctx.principal()).await?;
        self.identity_notices_of(principal).await
    }

    /// The same for a device of `principal`, which this endpoint is an identity authority of.
    pub async fn identity_notices_of(&self, principal: PrincipalId) -> Result<Vec<IdentityNotice>> {
        self.run(move |ctx| {
            Ok(
                entries_of(ctx.tx, principal, principal == ctx.principal()?)?
                    .into_iter()
                    .filter(|notice| {
                        !matches!(
                            IdentityEvent::from_authority(&notice.event),
                            Ok(Some(IdentityEvent::Record(IdentityRecord::Posture { .. })))
                        )
                    })
                    .collect(),
            )
        })
        .await
    }

    /// Take on what [`Self::identity_notices`] gave on another device of this principal. Each
    /// entry carries the sequencer's receipt and its authors' signatures, which are checked here
    /// as for one this device read itself. A device that needs this has no session to read the
    /// journal with, so nothing here waits for what may be missing before it.
    pub async fn take_identity_notices(&self, notices: Vec<IdentityNotice>) -> Result<()> {
        self.run_changed(move |ctx| {
            let principal = ctx.principal()?;
            for notice in &notices {
                verify_own(ctx, notice)?;
            }
            take_on(ctx, principal, &notices, (0, u64::MAX))?;
            for notice in &notices {
                deliver(ctx, notice, None)?;
            }
            crate::identity_recovery::announced_elsewhere(ctx, &notices)?;
            settle(ctx).map(drop)
        })
        .await
    }

    /// The journal position after which this device goes on reading without a session; 0 where the
    /// last such read came to the end (§4.6).
    pub async fn appeal_read_through(&self) -> Result<u64> {
        self.run(|ctx| {
            Ok(ctx
                .tx
                .get::<u64>(kind::SINGLETON, APPEAL_CURSOR)?
                .unwrap_or(0))
        })
        .await
    }

    /// Note it.
    pub async fn set_appeal_read_through(&self, position: u64) -> Result<()> {
        self.run(move |ctx| ctx.tx.put(kind::SINGLETON, APPEAL_CURSOR, &position))
            .await
    }

    /// Where each controller key of `principal`'s set is, as seen from `device`, from the journal
    /// entries held here (§12.9).
    pub async fn controller_custody(
        &self,
        principal: PrincipalId,
        device: rtk_types::DeviceId,
    ) -> Result<Vec<rtk_identity::KeyCustodyClass>> {
        self.run(move |ctx| {
            let set = state_of(ctx, principal)?
                .controller_set
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let (records, active) = custody(ctx, principal)?;
            Ok(rtk_identity::controller_custody(
                &set, device, &active, &records,
            ))
        })
        .await
    }

    /// Read this principal's identity journal from the sequencer and record every entry this
    /// device has not seen: how each device of the principal learns of a proposal, a veto or a
    /// recovery event when it is journaled. Newly learned events are broadcast into this
    /// device's own spaces.
    pub async fn sync_identity(&self, client: &BrokerClient) -> Result<IdentityState> {
        let principal = self.run(|ctx| ctx.principal()).await?;
        self.read_journal(client, principal, None).await?;
        self.run_changed(move |ctx| {
            let state = settle(ctx)?;
            crate::consent_ask::settle(ctx)?;
            keep_in_force(ctx, principal, false)?;
            crate::declaration::catch_up(ctx, principal)?;
            relay_open(ctx, &state)?;
            crate::openings::ask(ctx, &state)?;
            Ok(state)
        })
        .await
    }

    /// Journal the changes this device made to its principal's device set (a device it linked,
    /// one it removed, a recovery it took part in), in the order it made them, so every other
    /// device of the principal and its identity authority apply them too (§4.1). The first recovery
    /// code goes before them all.
    pub async fn submit_device_set_changes(&self, client: &BrokerClient) -> Result<()> {
        self.queue_first_code().await?;
        loop {
            let next = self
                .run(|ctx| {
                    Ok(ctx
                        .tx
                        .scan_after::<DeviceSetChange>(kind::DEVICE_SET_PENDING, &[], None, 1)?
                        .into_iter()
                        .next())
                })
                .await?;
            let Some((key, change)) = next else {
                return Ok(());
            };
            self.submit_identity_record(client, IdentityRecord::DeviceSet(change))
                .await?;
            self.run(move |ctx| ctx.tx.delete(kind::DEVICE_SET_PENDING, &key))
                .await?;
        }
    }

    /// The last position of this principal's identity journal this device has read: the
    /// position a KT publication of what it read reflects.
    pub async fn identity_journal_through(&self) -> Result<u64> {
        self.run(|ctx| Ok(ctx.tx.get::<u64>(kind::SINGLETON, CURSOR)?.unwrap_or(0)))
            .await
    }

    /// As the org identity authority of `access`'s principal, another principal than this
    /// endpoint's own: read that principal's identity journal under the access and record what
    /// it holds, as a member records a principal's broadcast notices, with every device-set
    /// change applied to this endpoint's view of the principal (§4.1, §4.6). Returns the journal
    /// position read through, which a KT publication for the principal reflects.
    pub async fn authority_sync(
        &self,
        client: &BrokerClient,
        access: AuthorityAccess,
    ) -> Result<u64> {
        let principal = access.access.statement.principal;
        if principal == self.run(|ctx| ctx.principal()).await? {
            return Err(Outcome::PolicyDenied.into());
        }
        match self.read_journal(client, principal, Some(access)).await? {
            (through, true) => Ok(through),
            _ => Err(Outcome::Overloaded.into()),
        }
    }

    /// Read `principal`'s journal on, at most [`MAX_LOG_PAGES`] pages of it, and record them. Returns
    /// the position read through and whether nothing follows. Where a page cannot be read, those
    /// before it are recorded all the same.
    async fn read_journal(
        &self,
        client: &BrokerClient,
        principal: PrincipalId,
        authority: Option<AuthorityAccess>,
    ) -> Result<(u64, bool)> {
        let mut reading = self.run(move |ctx| Reading::begin(ctx, principal)).await?;
        let mut more = Ok(true);
        for _ in 0..MAX_LOG_PAGES {
            more = self
                .read_page(client, &mut reading, authority.clone(), None)
                .await;
            if !matches!(more, Ok(true)) {
                break;
            }
            if reading.takes_away {
                self.run_changed(|ctx| reading.finish(ctx)).await?;
                reading = self.run(move |ctx| Reading::begin(ctx, principal)).await?;
            }
        }
        if reading.is_empty() {
            more = Ok(more?);
        }
        let complete = matches!(more, Ok(false));
        let through = self
            .run_changed(move |ctx| {
                let through = reading.finish(ctx)?;
                if complete {
                    ctx.tx
                        .delete(crate::resumption::UNREAD, principal.as_bytes())?;
                }
                Ok(through)
            })
            .await?;
        Ok((through, !more?))
    }

    /// Read the next page behind `reading`, with the access of `authority` or as a member of `space`.
    /// Whether more may follow it. A member's read names the principal's org, so a space's sequencer
    /// that does not home the principal reaches the broker that does (§18.1).
    async fn read_page(
        &self,
        client: &BrokerClient,
        reading: &mut Reading,
        authority: Option<AuthorityAccess>,
        space: Option<SpaceId>,
    ) -> Result<bool> {
        let (key, principal, after) = (reading.key, reading.principal, reading.through);
        let read = IdentityLogRead {
            principal,
            after,
            authority,
            space,
            org: space.and(reading.org),
        };
        let saved = self
            .run(move |ctx| {
                ctx.tx
                    .get::<CheckedPage>(CHECKED_PAGE, &position_key(principal, after))
            })
            .await?;
        let (through, notices, read_at) =
            if let Some((_, through, notices)) = saved.filter(|(signer, _, _)| *signer == key) {
                (through, notices, None)
            } else {
                let page: IdentityLog = client.request(&read, PAGE_TIMEOUT).await?;
                self.run(move |ctx| {
                    let (through, notices, read_at) = checked(&key, principal, after, page)?;
                    if through > after && read_through(ctx, principal)? <= after {
                        ctx.tx.put(
                            CHECKED_PAGE,
                            &position_key(principal, after),
                            &(key, through, &notices),
                        )?;
                    }
                    Ok((through, notices, read_at))
                })
                .await?
            };
        if through > after {
            reading.staged.push(after);
        }
        reading.read_at = read_at;
        reading.takes_away |= notices.iter().any(takes_away);
        reading.notices.extend(notices);
        reading.through = through;
        Ok(through > after)
    }

    fn membership_request(
        ctx: &Ctx<'_>,
        space: SpaceId,
    ) -> Result<rtk_broker::wire::IdentityMembership> {
        let identity = ctx.identity()?;
        let permission = Signed::sign(
            rtk_broker::identity_admission::JournalPermission {
                home: None,
                principal: identity.certificate.statement.principal,
                org: identity.credential.statement.org,
                device: ctx.inner.device,
                space,
                sequencer: crate::sequencer::id(ctx, space)?,
                expires: ctx.now.saturating_add(rtk_types::DurationMs::from_hours(1)),
                consent: None,
            },
            ctx.inner.keys().signing(),
        )?;
        Ok(rtk_broker::wire::IdentityMembership { permission })
    }

    /// Whether `receipt` proves this device's membership of `space` to a custodian. One that the
    /// checks refuse for any reason, a missing opening of the home among them, does not.
    fn proves_membership(
        ctx: &Ctx<'_>,
        space: SpaceId,
        receipt: &Signed<rtk_proto::admission::AdmissionReceipt>,
    ) -> Result<bool> {
        let peer = crate::sequencer::key(ctx, space)?;
        let home = ctx.inner.trust.broker;
        let checked =
            rtk_proto::admission::verified(receipt, &home, &peer, ctx.principal()?, space);
        Ok(matches!(checked, Ok(Some(permission)) if permission.device == ctx.inner.device))
    }

    /// The receipt kept for `space`, if it proves the membership. Any other counts as absent.
    fn kept_admission(
        ctx: &Ctx<'_>,
        space: SpaceId,
    ) -> Result<Option<Signed<rtk_proto::admission::AdmissionReceipt>>> {
        match ctx.tx.get(MEMBERSHIP_UPGRADED, space.as_bytes())? {
            Some(receipt) if Self::proves_membership(ctx, space, &receipt)? => Ok(Some(receipt)),
            _ => Ok(None),
        }
    }

    /// The same upgrade as the background scan, on demand for a custodian
    /// whose first read precedes the scan. Never send an unrelated receipt.
    pub(crate) async fn custody_admission(
        &self,
        client: &BrokerClient,
        space: SpaceId,
    ) -> Result<Signed<rtk_proto::admission::AdmissionReceipt>> {
        let held = self
            .run(move |ctx| Self::kept_admission(ctx, space))
            .await?;
        if let Some(receipt) = held {
            return Ok(receipt);
        }
        let upgrade = self
            .run(move |ctx| Self::membership_request(ctx, space))
            .await?;
        let accepted: rtk_broker::wire::IdentityMembershipAccepted =
            client.request(&upgrade, SUBMIT_TIMEOUT).await?;
        self.run(move |ctx| {
            let receipt = accepted.receipt;
            if receipt.statement.validation.statement.permission != upgrade.permission
                || !Self::proves_membership(ctx, space, &receipt)?
            {
                return Err(Outcome::SignatureInvalid.into());
            }
            ctx.tx
                .put(MEMBERSHIP_UPGRADED, space.as_bytes(), &receipt)?;
            ctx.tx
                .delete("identity-membership-retry", space.as_bytes())?;
            Ok(receipt)
        })
        .await
    }

    /// Upgrade existing native memberships before device loss (§4.6, §18.2). Each pass
    /// handles at most eight spaces, isolates a refusal, and backs off that space for an hour.
    /// Successful upgrades need no further device traffic and are kept by the sequencer.
    async fn upgrade_journal_memberships(&self, client: &BrokerClient) -> Result<()> {
        let upgrades = self
            .run(|ctx| {
                let mut upgrades = Vec::new();
                let after = ctx.tx.get::<Vec<u8>>(kind::SINGLETON, b"identity-membership-scan")?;
                let page: Vec<(Vec<u8>, Vec<u8>)> = ctx.tx.raw().prepare(
                    "SELECT key,value FROM sdk_records WHERE kind=?1 AND key>?2 ORDER BY key LIMIT ?3"
                )?.query_map(rusqlite::params![kind::SPACE, after.unwrap_or_default(), 8_i64], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<std::result::Result<_, _>>()?;
                if let Some((last, _)) = page.last() {
                    ctx.tx.put(kind::SINGLETON, b"identity-membership-scan", last)?;
                } else {
                    ctx.tx.delete(kind::SINGLETON, b"identity-membership-scan")?;
                }
                for (key, bytes) in page {
                    if ctx.tx.get::<Timestamp>("identity-membership-retry", &key)?
                        .is_some_and(|next| next > ctx.now) { continue; }
                    let record: crate::space::SpaceRecord = crate::store::stored(kind::SPACE, &bytes)?;
                    if !record.is_operational()
                        || !ctx.tx.exists(
                            crate::native_broker::PUBLISHED_SPACE,
                            record.space.as_bytes(),
                        )?
                        || Self::kept_admission(ctx, record.space)?.is_some()
                    {
                        continue;
                    }
                    upgrades.push(Self::membership_request(ctx,record.space)?);
                }
                Ok(upgrades)
            })
            .await?;
        let submissions = upgrades.into_iter().map(async |upgrade| {
            let space = upgrade.permission.statement.space;
            let result: Result<rtk_broker::wire::IdentityMembershipAccepted> =
                client.request(&upgrade, SUBMIT_TIMEOUT).await;
            self.run(move |ctx| {
                if let Ok(accepted) = &result
                    && accepted.receipt.statement.validation.statement.permission
                        == upgrade.permission
                    && Self::proves_membership(ctx, space, &accepted.receipt)?
                {
                    ctx.tx
                        .put(MEMBERSHIP_UPGRADED, space.as_bytes(), &accepted.receipt)?;
                    ctx.tx
                        .delete("identity-membership-retry", space.as_bytes())?;
                } else {
                    ctx.tx.put(
                        "identity-membership-retry",
                        space.as_bytes(),
                        &ctx.now.saturating_add(rtk_types::DurationMs::from_hours(1)),
                    )?;
                    note!(
                        Warn,
                        Step::Admission,
                        "identity membership upgrade held; retry after one hour",
                        space,
                        answered = result.is_ok(),
                        retry = rtk_types::DurationMs::from_hours(1)
                    );
                }
                Ok(())
            })
            .await
        });
        for result in futures::future::join_all(submissions).await {
            result?;
        }
        Ok(())
    }

    /// Read the identity journal of the other principals of this device's spaces, through a
    /// space it shares with each, and record what it holds as a broadcast notice is recorded
    /// (§4.6, §12.9): a principal that lost every device has none left to broadcast a recovery
    /// or re-issuance into its spaces, and its members withhold its high-risk rights while one is
    /// open all the same. One round reads at most 64 pages (`MEMBER_READ_PAGES`) for all of them
    /// together, one page of each in turn, in principal order from where the last round stopped,
    /// so every principal is reached in turn however many there are; the rest is read in later
    /// rounds. A journal that cannot be read now (the principal left the space) is tried again
    /// in a later round. Returns `overloaded` if another pass holds this endpoint's reader.
    pub async fn sync_member_identities(&self, client: &BrokerClient) -> Result<()> {
        let _reader = self
            .inner
            .member_reader
            .try_lock()
            .map_err(|_| Outcome::Overloaded)?;
        self.upgrade_journal_memberships(client).await?;
        self.read_members(client, None).await
    }

    pub(crate) async fn maintain_journals(
        &self,
        client: &BrokerClient,
        news: &tokio::sync::mpsc::Sender<crate::departure::Affected>,
    ) -> Result<()> {
        let _reader = self.inner.member_reader.lock().await;
        let (read, upgraded) = tokio::join!(
            self.read_members(client, Some(news)),
            self.upgrade_journal_memberships(client)
        );
        read.and(upgraded)
    }

    async fn read_members(
        &self,
        client: &BrokerClient,
        news: Option<&tokio::sync::mpsc::Sender<crate::departure::Affected>>,
    ) -> Result<()> {
        let mut turns = self.run(member_reads).await?;
        let mut reading = FuturesUnordered::new();
        let width = if news.is_some() { 7 } else { 1 };
        // One slow page does not end the round for the journals behind it.
        let cutoff = tokio::time::Instant::now() + PAGE_TIMEOUT;
        let mut issued = 0;
        loop {
            // Seven general places, plus one for a direct home read even behind a
            // silent peer. Looking ahead never checkpoints across an unserved turn.
            while issued < MEMBER_READ_PAGES
                && (issued < width || tokio::time::Instant::now() < cutoff)
            {
                let index = if reading.len() < width {
                    0
                } else if news.is_some() && reading.len() == width {
                    let Some(i) = turns.iter().position(|read| read.direct) else {
                        break;
                    };
                    i
                } else {
                    break;
                };
                let Some(read) = turns.remove(index) else {
                    break;
                };
                let principal = read.principal;
                if index == 0 {
                    self.run(move |ctx| ctx.tx.put(kind::SINGLETON, MEMBER_NEXT, &principal))
                        .await?;
                }
                issued += 1;
                reading.push(self.read_member_page(client, read));
            }
            let Some((read, result)) = reading.next().await else {
                break;
            };
            match result {
                Ok(true) => {
                    // What was only read and not recorded yet is no news.
                    if read.reading.is_none()
                        && let Some(news) = news
                    {
                        let _ = news.send(read.spaces.clone()).await;
                    }
                    turns.push_back(read);
                }
                Ok(false) => {}
                Err(error) => {
                    let principal = read.principal;
                    note!(
                        Warn,
                        Step::Journal,
                        "a member's identity journal was not read; asked again next round",
                        principal,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                    self.run(move |ctx| {
                        ctx.tx.put(
                            MEMBER_ROUTE,
                            principal.as_bytes(),
                            &(read.had_home, read.successor),
                        )
                    })
                    .await?;
                }
            }
        }
        // The round is over before these journals are.
        for read in turns {
            let (principal, route) = (read.principal, (read.had_home, read.route));
            if let Some(reading) = read.reading
                && let Err(error) = self.finish_member(reading, route).await
            {
                note!(
                    Warn,
                    Step::Journal,
                    "a member's identity journal was read but not taken in; asked again next round",
                    principal,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
            }
        }
        Ok(())
    }

    /// Whether the attacher's journal has no unread identity event (§4.7). A page can
    /// also skip unrelated authority events. Only an empty page at the head suffices.
    /// Learning events remains the job of the ordinary identity maintenance round.
    pub(crate) async fn attacher_current(
        &self,
        client: &BrokerClient,
        principal: PrincipalId,
        space: SpaceId,
    ) -> Result<bool> {
        let (mut after, key, own, org) = self
            .run(move |ctx| {
                Ok((
                    read_through(ctx, principal)?,
                    journal_key(ctx, principal)?,
                    principal == ctx.principal()?,
                    crate::facts::load(ctx.tx, principal)?
                        .map(|facts| facts.credential.statement.org),
                ))
            })
            .await?;
        for _ in 0..MAX_LOG_PAGES {
            let page: IdentityLog = client
                .request(
                    &IdentityLogRead {
                        principal,
                        after,
                        authority: None,
                        space: (!own).then_some(space),
                        org: if own { None } else { org },
                    },
                    PAGE_TIMEOUT,
                )
                .await?;
            if !page.entries.is_empty() {
                return Ok(false);
            }
            let (through, _, _) = checked(&key, principal, after, page)?;
            if through == after {
                return Ok(true);
            }
            after = through;
        }
        Ok(false)
    }

    /// A newly joined bridge may have the signed approval before it has the confirming
    /// device's standing. Catch up before making a permanent separation decision (§17.6).
    pub async fn sync_bridge_approvers(
        &self,
        client: &BrokerClient,
        space: SpaceId,
        approval: &crate::StandingApproval,
    ) -> Result<()> {
        // After commitment an approver may leave. The broker then withholds their
        // journal. The bridge must still verify the approval with the evidence it holds.
        let members = self.space_info(space).await?.members;
        let partner = self
            .run(move |ctx| Ok(crate::sequencer::partner(ctx.tx, space)?.is_some()))
            .await?;
        for &principal in approval.approvers().intersection(&members) {
            let route = (!partner, (partner, space));
            let mut reading = None;
            let mut more = true;
            for _ in 0..MAX_LOG_PAGES {
                more = self
                    .read_page_for_route(client, principal, route, &mut reading)
                    .await?;
                if !more {
                    break;
                }
            }
            if let Some(partial) = reading {
                self.finish_member(partial, route).await?;
            }
            if more {
                return Err(Outcome::PolicyInputStale.into());
            }
        }
        Ok(())
    }

    async fn read_member_page(
        &self,
        client: &BrokerClient,
        mut read: MemberRead,
    ) -> (MemberRead, Result<bool>) {
        let route = (read.had_home, read.route);
        let result = self
            .read_page_for_route(client, read.principal, route, &mut read.reading)
            .await;
        (read, result)
    }

    /// Read one more page of `principal`'s identity journal behind `reading`, or behind where this
    /// endpoint read it through, as a member of the space of the route. Whether more may follow.
    /// What was read stays in `reading` while more may follow and none of it takes anything away.
    /// Otherwise it is recorded at once: no server delays a removal by holding back the next page.
    async fn read_page_for_route(
        &self,
        client: &BrokerClient,
        principal: PrincipalId,
        (had_home, route): (bool, Route),
        reading: &mut Option<Reading>,
    ) -> Result<bool> {
        let mut pages = match reading.take() {
            Some(pages) => pages,
            None => self.run(move |ctx| Reading::begin(ctx, principal)).await?,
        };
        let more = self
            .read_page(client, &mut pages, None, Some(route.1))
            .await;
        match more {
            Ok(true) if !pages.takes_away => {
                *reading = Some(pages);
                return Ok(true);
            }
            Err(error) if pages.is_empty() => return Err(error),
            _ => self.finish_member(pages, (had_home, route)).await?,
        }
        if more? {
            return Ok(true);
        }
        self.run(move |ctx| {
            let through = read_through(ctx, principal)?;
            let withheld = entries_of(ctx.tx, principal, false)?
                .iter()
                .any(|notice| notice.receipt.statement.position > through);
            if withheld {
                return Err(Outcome::PolicyInputStale.into());
            }
            Ok(false)
        })
        .await
    }

    async fn finish_member(&self, reading: Reading, route: (bool, Route)) -> Result<()> {
        let principal = reading.principal;
        self.run_changed(move |ctx| {
            reading.finish(ctx)?;
            crate::declaration::catch_up(ctx, principal)?;
            ctx.tx.put(MEMBER_ROUTE, principal.as_bytes(), &route)
        })
        .await
    }

    /// As the org identity authority of `access`'s principal, journal its own `record` there:
    /// a re-issuance or the re-establishment of a contested controller set it announces, a recovery
    /// by code it admitted, or its veto of a one-key set's change (§4.6, §12.9). Returns the
    /// journaled notice.
    pub async fn authority_submit(
        &self,
        client: &BrokerClient,
        access: AuthorityAccess,
        own: IdentityRecord,
    ) -> Result<IdentityNotice> {
        let principal = access.access.statement.principal;
        if own.principal() != principal {
            return Err(Outcome::Malformed.into());
        }
        // The authority's own principal journals it like any of its events, and the broker asks for
        // the access where the authority alone may.
        if principal == self.run(|ctx| ctx.principal()).await? {
            let event = IdentityEvent::Record(own.clone()).to_authority()?;
            self.submit_record(client, own, Some(access)).await?;
            return self
                .run(move |ctx| {
                    entries_of(ctx.tx, principal, true)?
                        .into_iter()
                        .rev()
                        .find(|notice| notice.event == event)
                        .ok_or(SdkError::Outcome(Outcome::NotFound))
                })
                .await;
        }
        let event = IdentityEvent::Record(own).to_authority()?;
        let receipt: IdentityReceipt = client
            .request(
                &IdentitySubmit {
                    event: event.clone(),
                    authority: Some(access),
                },
                SUBMIT_TIMEOUT,
            )
            .await?;
        let notice = IdentityNotice {
            receipt: receipt.receipt,
            event,
        };
        let held = notice.clone();
        self.run_changed(move |ctx| {
            verify(ctx, &held)?;
            take_on_one(ctx, principal, &held).map(drop)
        })
        .await?;
        Ok(notice)
    }

    /// This principal's identity state now: the controller set in force, every journaled
    /// statement and recovery event and where its window stands.
    pub async fn identity_state(&self) -> Result<IdentityState> {
        self.run(|ctx| settle(ctx)).await
    }

    /// Changes already in force whose sealed text this device lacks.
    /// Their objection window has closed, so these are not pending vetoes.
    pub async fn unread_consent(&self) -> Result<Vec<ProposalId>> {
        self.run(|ctx| unread_ids(ctx, &settle(ctx)?)).await
    }

    /// The identity events of `principal` this endpoint holds, as a member sees them: its own
    /// journal for this principal, the broadcast notices for any other.
    pub async fn identity_events(&self, principal: PrincipalId) -> Result<IdentityState> {
        self.run(move |ctx| state_of(ctx, principal)).await
    }

    /// Whether `principal`'s identity has ended here: its org expelled it (§4.7), or a re-issuance
    /// of it stood unvetoed through
    /// its objection window, and a new principal took its place without continuity (§4.6).
    pub async fn identity_ended(&self, principal: PrincipalId) -> Result<bool> {
        self.run(move |ctx| ended(ctx.tx, &ctx.inner.trust, ctx.now, principal))
            .await
    }

    /// Whether `principal`'s high-risk rights are withheld here from its acting `device`: a
    /// recovery or re-issuance window of the principal is open, or the recovery that admitted
    /// `device` was vetoed (§4.6).
    pub async fn high_risk_withheld(
        &self,
        principal: PrincipalId,
        device: rtk_types::DeviceId,
    ) -> Result<bool> {
        self.run(move |ctx| withholds_high_risk(ctx, principal, device))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_round_reads_members_from_the_one_after_where_the_last_round_stopped() {
        let member = |n: u8| PrincipalId::from_bytes([n; 16]);
        let order = |members: &[u8], from: Option<u8>| {
            let members = members
                .iter()
                .map(|n| (member(*n), SpaceId::from_bytes([0; 16])))
                .collect();
            member_turns(members, from.map(member))
                .into_iter()
                .map(|(principal, _)| principal)
                .collect::<Vec<_>>()
        };
        assert_eq!(order(&[1, 2, 3, 4], None), [1, 2, 3, 4].map(member));
        assert_eq!(order(&[1, 2, 3, 4], Some(2)), [3, 4, 1, 2].map(member));
        assert_eq!(order(&[1, 2, 3, 4], Some(4)), [1, 2, 3, 4].map(member));
        // The principal the last round stopped at has left every space since.
        assert_eq!(order(&[1, 3, 4], Some(2)), [3, 4, 1].map(member));
        assert_eq!(order(&[], Some(2)), []);
    }
}
