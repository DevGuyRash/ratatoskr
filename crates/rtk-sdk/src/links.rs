//! Ordinary links on the endpoint (PRD §13.4–13.8, §13.10, §10.3, §10.6, §25 C1).
//!
//! Creating a link is a typed `link:create:⟨level⟩` request in the source space, run by the
//! [`EffectRunner`](crate::EffectRunner) like every other disclosure: the attempt record and the
//! disclosure intent are one evidence append, acknowledged by the broker's journal before the
//! box is sealed or anything is declared (write-before-effect, §7.10); the sealed `link-created`
//! control is accepted into the space before the broker is asked to serve the link
//! (declaration-before-serving, §13.8); and the broker's own creation is the effect's external
//! call, keyed by the link ID, so a retry after any crash finds the one link or creates it.
//!
//! The URL's fragment (an `age` identity), a passphrase and a gateway credential are private to
//! this endpoint's store and leave only through the caller-owned handoff that the daemon stages
//! for its authenticated client; they never enter a serializable type, a log or a request. What
//! the broker learns of a link is its [`Declaration`]; what members learn is the same,
//! sealed. The creator's endpoint ends serving (a signed `link.invalidate`) when it learns of a
//! burn of an included message, a tightening by an included author, or the loss of its own
//! authority, and revokes on request; neither recalls what a holder already acquired (§13.6).
use crate::admission_key::Step;
use crate::endpoint::Ctx;
use crate::{BrokerClient, Compose, Endpoint, Result, SdkError};
use rtk_env::log::{self, note};
use rtk_links::{
    LinkVerb, RetrievalMode,
    endpoint::{self as wire, activate_runner},
    linkbox::ViewKind,
    machine::{Declaration, DropReceiver, IpClass, State},
    snapshot::{Snapshot, SnapshotAttachment, SnapshotMessage},
};
use rtk_proto::{Payload, Signed};
use rtk_types::*;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

mod observations;
pub(crate) use observations::{observe, redemption_count};
mod dropbox;
mod open;
mod shortener;
pub(crate) use open::certificate_of;

pub(crate) use dropbox::abandon as abandon_deposits;
pub(crate) use dropbox::declared as receiving_declaration;
pub use dropbox::{DepositRef, DropOffer, MAX_CIPHERTEXT, SecretDeposit};
pub use open::{DropBoxInfo, OpenedLink};
pub use rtk_links::deposits::DepositTask;
pub use rtk_links::machine::NamedGateway;
pub(crate) use shortener::register_operations;
pub use shortener::{
    MAX_TAG_BYTES, MAX_TAGS, OpenShortening, SHORTEN, ShortCleanup, ShortReleased, ShortUrl,
    ShortenArgs, ShortenSpec, UNSHORTEN, UnshortenArgs, short_share_url,
};

const RECORD: &str = "link-record";
const IMPORTED: &str = "link-import-ledger";
const REFERENCE: &str = "link-reference";
const SECRET: &str = "link-credential";
const PASSPHRASE: &str = "link-passphrase";
const REVOCATION: &str = "link-revocation";
const CREATE_INTENT: &str = "link-create-intent";
const PASTE: &str = "link-paste";
const PASTE_CONSENT: &str = "link-paste-consent";
/// Routing metadata learned from a declaration or broker read. Never proof of liveness.
const DECLARED: &str = "link-declared";
/// The gateway an L3 link of this endpoint is served through.
const GATEWAY: &str = "link-gateway";
const GATEWAY_SECRET: &str = "rtk-link-gateway/1";
/// The sealed control that tells the room a link stopped serving.
pub(crate) const REVOKED_CONTROL: &str = "link-revoked";
const WRAP_INFO: &[u8] = b"ratatoskr.sdk.link-credential/1";
/// The most unexpired links one endpoint keeps state for.
const MAX_LINKS: usize = 4096;
const WAIT: std::time::Duration = std::time::Duration::from_secs(30);
/// How long a new holder's link waits for the broker to be told of the right.
const RIGHT_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// What a creator asks for.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkCreate {
    pub space: SpaceId,
    pub level: LinkLevel,
    pub verb: LinkVerb,
    pub mode: RetrievalMode,
    pub messages: Vec<MessageRef>,
    pub expiry: Timestamp,
    /// The rights the link would grant its holder; the ceiling refuses any it lists (§13.5).
    pub rights: BTreeSet<rtk_policy::Right>,
    /// Box content is exactly the single included message's attachment bytes (§13.10).
    pub paste: bool,
    /// A drop box (`verb = Post`): its quota, and for a secret box the receiver the custodian
    /// prepared (§13.5).
    pub drop: Option<DropSpec>,
    /// A shortener to attach once the link is live (§13.7). It is part of the declaration.
    pub shortener: Option<ShortenSpec>,
    /// A join link (`verb = JoinGuest`): whom it admits, and what they may do.
    pub join: Option<JoinSpec>,
    /// An enrollment link (`verb = Enroll`): whom it enrolls in this endpoint's org.
    pub enroll: Option<crate::EnrollSpec>,
}

/// How a join link admits, and what its guests may do (§13.5).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinSpec {
    /// The threads a guest may send in. It reads every thread from its join epoch on.
    pub threads: BTreeSet<ThreadId>,
    /// Whether the creator compares codes with each redeeming device before it is admitted.
    pub approve_on_redeem: bool,
    /// How many the link admits: one, for a link in `once` mode.
    pub uses: u32,
    /// What the link opens: the space, or, when the space is a projection (§7.9), the content
    /// this message's manifest names, and no other thread of its source.
    pub projection: Option<MessageRef>,
}

/// The most deposits one drop box may take (the per-link quota of §13.5).
pub const MAX_DROP_USES: u32 = 1000;

/// How a drop box receives.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropSpec {
    /// Deposits the box takes before it stops serving.
    pub uses: u32,
    /// For a secret drop box, the receiver its custodian prepared: `secret = true`, this
    /// principal, and the custodian's `age` recipient. A plain box gets a fresh receiver key,
    /// which this endpoint keeps to open what is posted to it.
    pub secret_receiver: Option<DropReceiver>,
    /// Another member's explicit offer to receive exactly this box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer: Option<Signed<DropOffer>>,
}

/// What a creation fixes besides its input, so that the plan can be remade identically at
/// execution.
#[derive(Clone, Default, Serialize, Deserialize)]
struct Extras {
    receiver: Option<DropReceiver>,
    admission_key: Option<rtk_crypto::X25519Public>,
}

/// Whether the form asked for is well formed. Whether a level offers a verb at all (post on L0,
/// say) is left to the link machine's typed verdict (§13.5), so that the refusal is the policy's
/// own.
fn check_shape(input: &LinkCreate, gateway: bool) -> Result<()> {
    // A ticket is never shortened (§13.7).
    if let Some(shortener) = &input.shortener {
        shortener.check(input.level, input.verb)?;
    }
    // An L3 link is served by the gateway its creator names, and only an L3 link is (§13.8).
    if (input.level == LinkLevel::L3) != gateway {
        return Err(Outcome::PolicyDenied.into());
    }
    // A gateway reads what is posted through it before it seals it to the receiver, and a secret
    // is for its custodian alone (§7.11).
    if input.level == LinkLevel::L3
        && input.drop.as_ref().is_some_and(|drop| {
            drop.secret_receiver.is_some()
                || drop
                    .offer
                    .as_ref()
                    .is_some_and(|o| o.statement.receiver.secret)
        })
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let bare = input.messages.is_empty() && !input.paste;
    let plain = bare && input.mode == RetrievalMode::Repeatable;
    if input.join.is_some() != (input.verb == LinkVerb::JoinGuest)
        || input.enroll.is_some() != (input.verb == LinkVerb::Enroll)
    {
        return Err(Outcome::Malformed.into());
    }
    let well_formed = match input.verb {
        // Whoever finds the URL of an unapproved link becomes a principal of the org, so a
        // human's device is always compared first (§13.5).
        LinkVerb::Enroll => {
            bare && input.drop.is_none()
                && input.mode == RetrievalMode::Once
                && input.enroll.is_some_and(|enroll| match enroll.kind {
                    rtk_proto::PrincipalKind::Human => enroll.approve_on_redeem,
                    rtk_proto::PrincipalKind::Agent => true,
                    _ => false,
                })
        }
        LinkVerb::JoinGuest => {
            bare && input.drop.is_none()
                && input.join.as_ref().is_some_and(|join| {
                    (1..=crate::join_link::MAX_THREADS).contains(&join.threads.len())
                        && (1..=crate::MAX_JOIN_USES).contains(&join.uses)
                        && (input.mode == RetrievalMode::Repeatable || join.uses == 1)
                })
        }
        LinkVerb::Post => {
            plain
                && input
                    .drop
                    .as_ref()
                    .is_some_and(|drop| (1..=MAX_DROP_USES).contains(&drop.uses))
        }
        _ => input.drop.is_none() && (input.level != LinkLevel::L0 || plain),
    };
    if well_formed {
        Ok(())
    } else {
        Err(Outcome::Malformed.into())
    }
}

/// A link as its creator's endpoint reports it: the broker's record without any credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkSummary {
    pub declaration: Declaration,
    pub state: State,
    pub public_url: String,
    pub fetches: u64,
    pub redemptions: u32,
    pub ip_classes: BTreeMap<IpClass, u64>,
}

/// A creation that is durably planned; running it is idempotent under this identity.
#[derive(Debug)]
pub struct LinkPrepared {
    pub link: LinkId,
    pub request: RequestId,
    pub declaration: Declaration,
}

/// What the gateway operator and the readers of a new L3 link need: the signed creation the
/// gateway imports, and the generated `Authorization` value. Never `Debug` or `Serialize`.
pub struct GatewayHandoff {
    pub public_url: String,
    pub authorization: Zeroizing<String>,
    pub creation: Signed<rtk_links::wire::CreateRequest>,
}

/// A live link and, for its creator only, the private factor that opens it.
pub struct LinkCreated {
    pub summary: LinkSummary,
    pub credential: Option<Zeroizing<Vec<u8>>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Reference {
    space: SpaceId,
    origin: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Declared {
    space: SpaceId,
    creator: PrincipalId,
    level: LinkLevel,
    ended_at: Option<Timestamp>,
}

// A coarse link intent alone says nothing about a particular message. Keep only
// the source membership from the creator's authenticated declaration, never a
// list response or a Welcome. A conflicting declaration leaves the scope unknown.
const SOURCES: &str = "link-declared-sources";
type SourcesHeld = Option<rtk_proto::ApprovalScope>;

fn remember_sources(tx: &crate::store::Tx<'_>, d: &Declaration) -> Result<()> {
    let key = rtk_codec::to_vec(&(d.space, d.ledger, d.device, d.level, d.expiry))?;
    match tx.get::<SourcesHeld>(SOURCES, &key)? {
        None => tx.put(SOURCES, &key, &Some(&d.scope)),
        Some(Some(old)) if old != d.scope => tx.put(SOURCES, &key, &SourcesHeld::None),
        _ => Ok(()),
    }
}

pub(crate) fn includes_message(
    tx: &crate::store::Tx<'_>,
    intent: &rtk_proto::DisclosureIntent,
    level: LinkLevel,
    object: Option<rtk_labels::ledger::ExportedObjectId>,
    message: MessageRef,
) -> Result<Option<bool>> {
    let Some(expiry) = intent.expiry else {
        return Ok(None);
    };
    let key = rtk_codec::to_vec(&(intent.space, intent.ledger_id, intent.actor, level, expiry))?;
    let scope = match tx.get::<SourcesHeld>(SOURCES, &key)? {
        Some(scope) => scope,
        // Existing creator records predate the source index.
        None => {
            let Some(rtk_labels::ledger::ExportedObjectId::Link(link)) = object else {
                return Ok(None);
            };
            let Some(creation) = tx
                .get::<Saved>(RECORD, link.as_bytes())?
                .and_then(|saved| saved.creation)
            else {
                return Ok(None);
            };
            let d = creation.statement.record.declaration();
            if (d.space, d.ledger, d.device, d.level, d.expiry)
                != (intent.space, intent.ledger_id, intent.actor, level, expiry)
            {
                return Ok(None);
            }
            Some(d.scope.clone())
        }
    };
    Ok(match scope {
        Some(rtk_proto::ApprovalScope::Resolved(items)) => {
            Some(items.contains(&(message.seq, message.header_digest)))
        }
        _ => None,
    })
}

pub(crate) fn note_declared(ctx: &Ctx<'_>, d: &Declaration) -> Result<()> {
    remember_sources(ctx.tx, d)?;
    if ctx
        .tx
        .get::<Declared>(DECLARED, d.link.as_bytes())?
        .is_none()
    {
        ctx.tx.put(
            DECLARED,
            d.link.as_bytes(),
            &Declared {
                space: d.space,
                creator: d.creator,
                level: d.level,
                ended_at: None,
            },
        )?;
    }
    Ok(())
}

/// A broker row takes precedence over an unconfirmed member declaration. Never reset
/// a previously observed end just because a read was in flight.
fn remember_link(
    ctx: &Ctx<'_>,
    space: SpaceId,
    link: LinkId,
    creator: PrincipalId,
    level: LinkLevel,
) -> Result<()> {
    let old = ctx.tx.get::<Declared>(DECLARED, link.as_bytes())?;
    if old
        .as_ref()
        .is_some_and(|d| d.space == space && d.creator == creator && d.level == level)
    {
        return Ok(());
    }
    let ended_at = old.filter(|d| d.space == space).and_then(|d| d.ended_at);
    ctx.tx.put(
        DECLARED,
        link.as_bytes(),
        &Declared {
            space,
            creator,
            level,
            ended_at,
        },
    )
}

/// Who created `link`, as far as this device was told of it.
pub(crate) fn creator_of(ctx: &Ctx<'_>, link: LinkId) -> Result<Option<PrincipalId>> {
    let declared = ctx.tx.get::<Declared>(DECLARED, link.as_bytes())?;
    Ok(declared.map(|declared| declared.creator))
}

/// Record that a link ended: the creator's record forgets its holder factor, and the room's
/// indicator and label stop counting it.
fn record_ended(ctx: &mut Ctx<'_>, space: SpaceId, link: LinkId, cause: EndedBy) -> Result<()> {
    if let Some(mut state) = ctx.tx.get::<Saved>(RECORD, link.as_bytes())? {
        if state.ended.is_none() {
            state.ended = Some(cause);
            state.ended_at = Some(ctx.now);
            ctx.tx.put(RECORD, link.as_bytes(), &state)?;
        }
        ctx.tx.delete(SECRET, link.as_bytes())?;
        ctx.tx.delete(PASSPHRASE, link.as_bytes())?;
        ctx.tx.delete(FALLEN, link.as_bytes())?;
    }
    crate::link_enroll::ended(ctx, link)?;
    crate::link_join::ended(ctx, link)?;
    note_ended(ctx, space, link)?;
    crate::egress::end_link_path(ctx, space, link)
}

/// A link of this device's whose creator lost its right, by link. That it was given back since
/// does not matter (§13.6).
const FALLEN: &str = "link-fallen";

/// Mark this device's own links into `space` that stand no longer at `at`: the join links among
/// `closed`, and the enrollment links, which the shared state does not hold. The next sweep ends
/// them at the broker ([`BrokerClient::enforce_links`]).
pub(crate) fn mark_fallen(
    ctx: &Ctx<'_>,
    space: SpaceId,
    policy: &crate::SpacePolicy,
    closed: &[LinkId],
    at: Timestamp,
) -> Result<()> {
    fall(ctx, space, |link| {
        link.verb == LinkVerb::Enroll && !policy.stands(link, at) || closed.contains(&link.link)
    })
}

/// This device is out of `space`, or came back into it: its enrollment links there end for good. Its join links ended in
/// the shared state.
pub(crate) fn left(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    fall(ctx, space, |link| link.verb == LinkVerb::Enroll)
}

fn fall(ctx: &Ctx<'_>, space: SpaceId, falls: impl Fn(&Declaration) -> bool) -> Result<()> {
    for (_, saved) in ctx.tx.scan::<Saved>(RECORD, &[])? {
        let live = saved.committed && saved.ended.is_none();
        if !live || saved.draft.space != space || !falls(&saved.draft) {
            continue;
        }
        ctx.tx.put(FALLEN, saved.link.as_bytes(), &())?;
        if saved.draft.verb == LinkVerb::Enroll {
            crate::link_enroll::ended(ctx, saved.link)?;
        }
    }
    Ok(())
}

/// Whether this device knows that its link `link` was revoked or had to end.
pub(crate) fn has_ended(ctx: &Ctx<'_>, link: LinkId) -> Result<bool> {
    let saved = ctx.tx.get::<Saved>(RECORD, link.as_bytes())?;
    Ok(
        saved.is_none_or(|saved| saved.ended.is_some())
            || ctx.tx.exists(FALLEN, link.as_bytes())?,
    )
}

/// The space's state says a join link was revoked.
pub(crate) fn record_revoked(ctx: &mut Ctx<'_>, space: SpaceId, link: LinkId) -> Result<()> {
    record_ended(ctx, space, link, EndedBy::Revoked)
}

fn note_ended(ctx: &Ctx<'_>, space: SpaceId, link: LinkId) -> Result<()> {
    if let Some(mut declared) = ctx.tx.get::<Declared>(DECLARED, link.as_bytes())? {
        if declared.space != space {
            return Err(Outcome::TargetMismatch.into());
        }
        declared.ended_at.get_or_insert(ctx.now);
        ctx.tx.put(DECLARED, link.as_bytes(), &declared)?;
    }
    Ok(())
}

/// Queue the room's notice that `link` stopped serving, once.
fn announce_ended(ctx: &mut Ctx<'_>, space: SpaceId, link: LinkId) -> Result<()> {
    if ctx
        .tx
        .get::<Declared>(DECLARED, link.as_bytes())?
        .is_some_and(|d| d.ended_at.is_some())
    {
        return Ok(());
    }
    let record = crate::space::load(ctx.tx, space)?;
    let name = if record.policy.join_links.is_open(link) {
        crate::join_link::ENDED_CONTROL
    } else {
        REVOKED_CONTROL
    };
    crate::outbox::queue(
        ctx,
        Compose::new(
            space,
            record.main_thread,
            Payload::Control(rtk_proto::ControlPayload::Domain {
                name: name.into(),
                body: rtk_codec::to_vec(&link)?,
            }),
        ),
    )?;
    Ok(())
}

/// Another member says a link stopped serving. Only those who may revoke it are believed
/// (§13.8): its creator, a holder of its level's right, or a space admin.
pub(crate) fn receive_revocation(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let link: LinkId = rtk_codec::from_slice(bytes)?;
    // A control can arrive before the first inventory read.
    let Some(declared) = ctx.tx.get::<Declared>(DECLARED, link.as_bytes())? else {
        return Ok(());
    };
    let record = crate::space::load(ctx.tx, space)?;
    if declared.space != space
        || (declared.creator != sender
            && !record.policy.holds_at(sender, "space:admin", ctx.now)
            && !record.policy.holds_at(
                sender,
                &format!("link:create:{:?}", declared.level),
                ctx.now,
            ))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    record_ended(ctx, space, link, EndedBy::Revoked)
}

#[derive(Clone, Serialize, Deserialize)]
struct Saved {
    input: LinkCreate,
    origin: String,
    link: LinkId,
    request: RequestId,
    created_at: Timestamp,
    capability: rtk_proto::CapabilityRef,
    draft: Declaration,
    request_outbox: Option<crate::OutboxId>,
    control: Option<crate::OutboxId>,
    creation: Option<Signed<rtk_links::wire::CreateRequest>>,
    /// An L0 handle's creation, which has no attempt to journal.
    handle: Option<Signed<rtk_links::wire::CreateHandle>>,
    extras: Extras,
    committed: bool,
    /// The cause serving was ended for, once this endpoint did so, and when.
    ended: Option<EndedBy>,
    ended_at: Option<Timestamp>,
}

impl Saved {
    /// Whether the link serves no more, as far as its creator knows.
    fn over(&self, now: Timestamp) -> bool {
        self.ended.is_some() || self.draft.expiry <= now
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum EndedBy {
    Revoked,
    Invalidated,
    /// It turned away as many devices as a link can keep out.
    Leaked,
}

pub(crate) fn mapped(error: impl HasOutcome) -> SdkError {
    error.outcome().into()
}

pub(crate) fn private_put(ctx: &mut Ctx<'_>, kind: &str, link: LinkId, value: &[u8]) -> Result<()> {
    let value = crate::keys::seal_local(
        ctx.inner.keystore.as_ref(),
        ctx.rng,
        WRAP_INFO,
        link.as_bytes(),
        value,
    )?;
    ctx.tx.put(kind, link.as_bytes(), &value)
}

pub(crate) fn private_get(
    ctx: &Ctx<'_>,
    kind: &str,
    link: LinkId,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    ctx.tx
        .get::<crate::keys::SealedLocal>(kind, link.as_bytes())?
        .map(|sealed| {
            crate::keys::open_local(
                ctx.inner.keystore.as_ref(),
                &sealed,
                WRAP_INFO,
                link.as_bytes(),
            )
        })
        .transpose()
}

fn saved(ctx: &Ctx<'_>, link: LinkId) -> Result<Saved> {
    ctx.tx
        .get(RECORD, link.as_bytes())?
        .ok_or_else(|| Outcome::NotFound.into())
}

pub(crate) fn passphrase(
    bytes: Option<Zeroizing<Vec<u8>>>,
) -> Result<Option<rtk_crypto::Passphrase>> {
    bytes
        .map(|bytes| {
            if bytes.is_empty() || bytes.len() > 4096 {
                return Err(Outcome::Malformed.into());
            }
            let text =
                std::str::from_utf8(&bytes).map_err(|_| SdkError::from(Outcome::Malformed))?;
            Ok(rtk_crypto::Passphrase::new(text.to_owned()))
        })
        .transpose()
}

fn public_url(d: &Declaration, origin: &str) -> Result<String> {
    let origin = d
        .gateway
        .as_ref()
        .map_or(origin, |gateway| gateway.origin.as_str());
    Ok(
        rtk_links::urls::PublicLinkUrl::new(rtk_net::Origin::parse(origin)?, d.link)
            .map_err(mapped)?
            .as_str()
            .into(),
    )
}

/// The declaration without the ledger entry its attempt made, which only the attempt knows.
fn semantic_declaration(d: &Declaration) -> Declaration {
    let mut d = d.clone();
    d.ledger = rtk_proto::LedgerId::from_bytes([0; 16]);
    d
}

/// The private handoff of a link's holder factor: the shareable URL with its fragment. Never
/// `Debug`, `Display` or `Serialize`.
pub struct LinkCredential {
    pub space: SpaceId,
    pub link: LinkId,
    pub public_url: String,
    fragment: rtk_links::urls::Fragment,
}

impl LinkCredential {
    /// Parse the private export of [`Endpoint::link_credential`].
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 4096 {
            return Err(Outcome::Malformed.into());
        }
        let text = std::str::from_utf8(bytes).map_err(|_| SdkError::from(Outcome::Malformed))?;
        let mut lines = text.split('\n');
        if lines.next() != Some("rtk-link-credential/1") {
            return Err(Outcome::Malformed.into());
        }
        let space = lines
            .next()
            .ok_or(Outcome::Malformed)?
            .parse()
            .map_err(|_| SdkError::from(Outcome::Malformed))?;
        let url = lines.next().ok_or(Outcome::Malformed)?;
        if lines.next().is_some() {
            return Err(Outcome::Malformed.into());
        }
        let opened = rtk_links::urls::OpenUrl::parse(url).map_err(mapped)?;
        opened.verify_final_origin().map_err(mapped)?;
        let public =
            rtk_links::urls::PublicLinkUrl::parse(opened.destination().url()).map_err(mapped)?;
        Ok(Self {
            space,
            link: public.id(),
            public_url: public.as_str().into(),
            fragment: opened.fragment,
        })
    }

    /// The URL to share, with the key in its fragment, as the private handoff bytes.
    fn export(&self) -> Result<Zeroizing<Vec<u8>>> {
        let url = self.fragment.share(&self.public_url).map_err(mapped)?;
        Ok(Zeroizing::new(
            format!("rtk-link-credential/1\n{}\n{}", self.space, url.as_str()).into_bytes(),
        ))
    }

    /// The shareable URL.
    pub fn share_url(&self) -> Result<Zeroizing<String>> {
        self.fragment.share(&self.public_url).map_err(mapped)
    }

    /// The URL to share for a link a shortener released `short` for: the fragment is appended to
    /// the short URL, which redirects to this link's origin.
    pub fn share_url_at(&self, short: &str) -> Result<Zeroizing<String>> {
        self.fragment.share(short).map_err(mapped)
    }
}

fn required_rights(input: &LinkCreate) -> Result<BTreeSet<rtk_policy::Right>> {
    let mut names = vec![
        format!("link:create:{:?}", input.level),
        "request:root".into(),
    ];
    // The registry's descriptor for `link:create:L1` and `L2` names `declassify`. A ticket
    // discloses nothing of the space and lets somebody in instead (§13.8).
    if matches!(input.verb, LinkVerb::JoinGuest | LinkVerb::Enroll) {
        names.push("invite".into());
    } else if input.level != LinkLevel::L0 {
        names.push("declassify".into());
    }
    names
        .into_iter()
        .map(|name| rtk_policy::Right::new(name).map_err(SdkError::from))
        .collect()
}

/// A token for this device's own request about a link, limited to rights the requester holds: the
/// capability of a grant that carries them all, or one this device issues to itself for rights its
/// principal has by default or by a role (§12.2, §12.3).
fn mint_own_capability(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    required: BTreeSet<rtk_policy::Right>,
) -> Result<rtk_proto::CapabilityRef> {
    let record = crate::space::load(ctx.tx, space)?;
    let principal = ctx.principal()?;
    if let Some(held) = crate::governance::held_capability(ctx, &record, principal, &required)? {
        return Ok(held);
    }
    crate::space::own_capability(ctx, &record, required, DurationMs::from_mins(10))
}

/// Whether the link lets somebody in, as a join or enrollment link does, and discloses nothing.
fn admits(declaration: &Declaration) -> bool {
    matches!(declaration.verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
}

/// Read the registry's entry for `operation` by the link it creates, if it creates one that
/// admits (§13.8): the core entry is that of a snapshot link.
pub(crate) fn amend_registry(
    registry: &mut Cow<'_, rtk_policy::OperationRegistry>,
    operation: &rtk_policy::OperationRequest,
) {
    if rtk_codec::from_slice::<Declaration>(&operation.args).is_ok_and(|declaration| {
        admits(&declaration) && operation.op == format!("link:create:{:?}", declaration.level)
    }) {
        registry.to_mut().admit_by_link(&operation.op);
    }
}

/// L3 always needs a separate approval (§6.9). Space policy can require a higher
/// threshold. Only a view snapshot is a declassification (§13.8).
pub(crate) fn request_descriptor(
    ctx: &Ctx<'_>,
    record: &crate::space::SpaceRecord,
    op: &str,
    args: &[u8],
) -> rtk_policy::OperationDescriptor {
    let mut descriptor = ctx.inner.registry.resolve(op);
    if matches!(
        op,
        "link:create:L0" | "link:create:L1" | "link:create:L2" | "link:create:L3"
    ) && let Ok(declaration) = rtk_codec::from_slice::<Declaration>(args)
        && declaration.space == record.space
        && op == format!("link:create:{:?}", declaration.level)
    {
        descriptor.approval_required = declaration.level == LinkLevel::L3;
        descriptor.ceremony_required = descriptor.approval_required;
        if admits(&declaration) {
            descriptor = descriptor.admitting();
        }
    }
    descriptor
}

/// The effective rights of this member for `declaration`'s operation, evaluated per source
/// thread so a thread-scoped grant cannot become a whole-space export.
fn authorize_creation(
    ctx: &Ctx<'_>,
    declaration: &Declaration,
    capability: &rtk_proto::CapabilityRef,
) -> Result<BTreeSet<rtk_policy::Right>> {
    crate::recovery_evidence::require_ready(ctx)?;
    require_level(ctx.tx, declaration.level)?;
    crate::facts::require_fresh_in(ctx, declaration.space)?;
    let record = crate::space::load(ctx.tx, declaration.space)?;
    // A link an agent makes is an effect of its own.
    if ctx.identity()?.credential.statement.kind != rtk_proto::PrincipalKind::Human
        && crate::andon::on_own_work(ctx, declaration.space)?.stop_execution
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let mut threads = BTreeSet::new();
    if let rtk_proto::ApprovalScope::Resolved(sources) = &declaration.scope {
        for (seq, digest) in sources {
            let held = crate::receive::message(ctx.tx, declaration.space, *seq)?
                .filter(|held| held.reference().header_digest == *digest)
                .ok_or(Outcome::NotVisible)?;
            threads.insert(held.header.statement.thread);
        }
    }
    if threads.is_empty() {
        threads.insert(record.main_thread);
    }
    let certificate = ctx.identity()?.certificate.statement;
    let mut intersection: Option<BTreeSet<rtk_policy::Right>> = None;
    for thread in threads {
        let operation = rtk_policy::OperationRequest {
            space: Some(declaration.space),
            thread: Some(thread),
            ..rtk_policy::OperationRequest::new(
                format!("link:create:{:?}", declaration.level),
                rtk_codec::to_vec(declaration)?,
            )
        };
        let rights = crate::receive::operation_authority(
            ctx,
            &record,
            &certificate,
            &operation,
            capability,
            certificate.device_key,
            rtk_policy::Boundary::ExternalCall,
            true,
        )?;
        intersection = Some(match intersection {
            None => rights,
            Some(old) => old.intersection(&rights).cloned().collect(),
        });
    }
    intersection.ok_or_else(|| Outcome::PolicyDenied.into())
}

/// Whether the author of `reference` still allows a snapshot of it (§12.9, §8.8). A paste's
/// note is the creator's own explicit act in its own note-to-self space: it allows the
/// snapshot it was written to make for as long as the paste lives, though a published
/// narrowing by the same author still ends it.
fn source_consent(
    ctx: &Ctx<'_>,
    reference: MessageRef,
    author: PrincipalId,
    body: &rtk_proto::SealedBody,
) -> Result<()> {
    let record = crate::space::load(ctx.tx, reference.space)?;
    let explicit_paste = ctx
        .tx
        .get::<(MessageRef, Timestamp)>(
            PASTE_CONSENT,
            &crate::store::seq_key(reference.space, reference.seq),
        )?
        .is_some_and(|(message, until)| message == reference && until > ctx.now)
        && author == ctx.principal()?
        && record.policy.kind == crate::SpaceKind::Solo
        && body.derivative_policy.snapshot == rtk_proto::DerivativeValue::Allow;
    if !explicit_paste {
        return crate::derivation::author_consent(
            ctx,
            reference,
            author,
            body,
            rtk_policy::DerivativeKind::Snapshot,
        );
    }
    let held = crate::receive::message(ctx.tx, reference.space, reference.seq)?
        .ok_or(Outcome::NotVisible)?;
    crate::governance::derivative_narrowing_gate(
        ctx,
        &record,
        author,
        held.header.statement.thread,
        true,
    )?;
    if crate::derivation::projection(ctx, reference.space, author)?
        .is_some_and(|projection| projection.value != rtk_proto::DerivativeValue::Allow)
    {
        return Err(Outcome::DeclinedByRecipientPolicy.into());
    }
    Ok(())
}

/// A message the snapshot includes: its reference, author, the author's delegate that wrote it,
/// thread, delivery time and body.
type Included = (
    MessageRef,
    PrincipalId,
    Option<PrincipalId>,
    ThreadId,
    Timestamp,
    rtk_proto::SealedBody,
);

pub(crate) struct Sources {
    pub(crate) withheld: BTreeSet<PrincipalId>,
    pub(crate) sources: Vec<rtk_links::machine::SnapshotSource>,
    messages: Vec<Included>,
}

/// Resolve the included messages to the facts `prepare` decides on, and the content to seal.
pub(crate) fn resolve_sources(
    ctx: &Ctx<'_>,
    space: SpaceId,
    references: &[MessageRef],
) -> Result<Sources> {
    let mut withheld = BTreeSet::new();
    let mut sources = Vec::new();
    let mut messages = Vec::new();
    let record = crate::space::load(ctx.tx, space)?;
    for reference in references {
        if reference.space != space {
            return Err(Outcome::TargetMismatch.into());
        }
        let held = crate::receive::message(ctx.tx, space, reference.seq)?
            .filter(|held| held.reference() == *reference && held.has_content())
            .ok_or(Outcome::NotVisible)?;
        let per_principal = held.header.statement.burn_class.is_per_principal();
        // A control may name no ceiling although the space's ends it ([`crate::state_control`]).
        if per_principal || matches!(held.header.statement.kind, Kind::Secret | Kind::Control) {
            return Err(Outcome::PolicyDenied.into());
        }
        crate::dispatch::retention_gate(ctx, *reference)?.map_err(SdkError::from)?;
        let bytes = crate::receive::message_body(ctx.tx, space, reference.seq)?
            .ok_or(Outcome::TargetBurned)?;
        let body = rtk_proto::SealedBody::from_plaintext(&bytes)?;
        let file_end = body.first_file_end(held.annotation.statement.delivered_at);
        if file_end.is_some_and(|end| end <= ctx.clock) {
            return Err(Outcome::TargetBurned.into());
        }
        let allowed = match source_consent(ctx, *reference, held.sender, &body) {
            Ok(()) => true,
            Err(error)
                if matches!(
                    error.outcome(),
                    Outcome::PolicyDenied
                        | Outcome::DeclinedByRecipientPolicy
                        | Outcome::QuoteDeniedByAuthor
                ) =>
            {
                withheld.insert(held.sender);
                false
            }
            Err(error) => return Err(error),
        };
        let mut burn_at = file_end;
        let class = crate::space_management::source_class(ctx.tx, &record, &held)?;
        for trigger in class.burn.triggers.triggers() {
            let at = match trigger {
                BurnTrigger::AtTime { at } => Some(*at),
                BurnTrigger::AfterDuration { after } => Some(
                    held.annotation
                        .statement
                        .delivered_at
                        .saturating_add(*after),
                ),
                _ => None,
            };
            if let Some(at) = at {
                burn_at = Some(burn_at.map_or(at, |old: Timestamp| old.min(at)));
            }
        }
        sources.push(rtk_links::machine::SnapshotSource {
            message: *reference,
            kind: held.header.statement.kind.clone(),
            derivative_allowed: allowed,
            per_principal_burn: per_principal,
            burn_at,
            ceiling_at: class
                .retention
                .ceiling()
                .into_iter()
                .chain(held.header.statement.retention_class.ceiling())
                .min()
                .map(|duration| {
                    held.annotation
                        .statement
                        .delivered_at
                        .saturating_add(duration)
                }),
        });
        if allowed {
            messages.push((
                *reference,
                held.sender,
                crate::delegate::writer(ctx, &held.header.statement)?,
                held.header.statement.thread,
                held.annotation.statement.delivered_at,
                body,
            ));
        }
    }
    Ok(Sources {
        sources,
        messages,
        withheld,
    })
}

/// Re-open the exact copy this creator committed to when making a projection ticket.
pub(crate) fn projection_seed(
    ctx: &Ctx<'_>,
    link: LinkId,
) -> Result<Option<crate::ExportSelection>> {
    let held = saved(ctx, link)?;
    let Some(digest) = crate::join_link::projection(&held.draft) else {
        return Ok(None);
    };
    let join = held.input.join.as_ref().ok_or(Outcome::TargetMismatch)?;
    let manifest = projected(ctx, held.input.space, join)?.ok_or(Outcome::TargetMismatch)?;
    if crate::join_link::manifest_digest(&manifest)? != digest {
        return Err(Outcome::TargetMismatch.into());
    }
    Ok(Some(manifest.statement.selection))
}

/// The manifest of the projection a join link opens, as this endpoint made it.
fn projected(
    ctx: &Ctx<'_>,
    space: SpaceId,
    join: &JoinSpec,
) -> Result<Option<Signed<crate::ProjectionManifest>>> {
    let Some(copy) = join.projection else {
        return Ok(None);
    };
    let manifest = crate::derivation::held_manifest(ctx, copy)?;
    let selection = &manifest.statement.selection;
    if copy.space != space
        || selection.destination != space
        || !selection.projection
        || manifest.statement.projector != ctx.inner.device
    {
        return Err(Outcome::TargetMismatch.into());
    }
    Ok(Some(manifest))
}

/// What a join link opens, resolved against what this endpoint holds: every thread it names is
/// one of the space's, and a projection is one this device made here.
fn join_target(
    ctx: &Ctx<'_>,
    space: SpaceId,
    join: &JoinSpec,
) -> Result<rtk_links::machine::JoinTarget> {
    let record = crate::space::load(ctx.tx, space)?;
    for thread in &join.threads {
        if !crate::space::knows_thread(ctx.tx, &record, *thread)? {
            return Err(Outcome::NotFound.into());
        }
    }
    Ok(match projected(ctx, space, join)? {
        None => rtk_links::machine::JoinTarget::Space,
        Some(manifest) => rtk_links::machine::JoinTarget::Projection {
            space,
            thread: manifest.statement.selection.thread,
            manifest_digest: crate::join_link::manifest_digest(&manifest)?,
        },
    })
}

#[allow(clippy::too_many_arguments)]
fn plan(
    ctx: &mut Ctx<'_>,
    input: &LinkCreate,
    link: LinkId,
    created_at: Timestamp,
    capability: &rtk_proto::CapabilityRef,
    ledger: rtk_proto::LedgerId,
    extras: &Extras,
) -> Result<(rtk_links::machine::CreationDraft, Vec<Included>)> {
    let record = crate::space::load(ctx.tx, input.space)?;
    crate::space::require_sendable(&record)?;
    crate::recovery_evidence::require_ready(ctx)?;
    crate::facts::require_fresh_in(ctx, input.space)?;
    if !rtk_policy::link_grants_allowed(&ctx.inner.registry, &input.rights) {
        return Err(Outcome::PolicyDenied.into());
    }
    let token = rtk_policy::CapabilityToken::from_bytes(capability.0.clone())?;
    let creator_revocation_ids =
        token.revocation_ids(crate::capability::issuer(ctx, &record, &token)?.root)?;
    let resolved = resolve_sources(ctx, input.space, &input.messages)?;
    if input.level == LinkLevel::L3 && input.verb == LinkVerb::View && resolved.messages.is_empty()
    {
        return Err(Outcome::Malformed.into());
    }
    let info = crate::space::info(ctx, input.space)?;
    let gateway: Option<rtk_links::machine::NamedGateway> = ctx.tx.get(GATEWAY, link.as_bytes())?;
    let gateway_accepted = gateway.is_some();
    let spec = rtk_links::machine::CreateSpec {
        id: link,
        creator: ctx.principal()?,
        device: ctx.inner.device,
        space: input.space,
        ledger,
        level: input.level,
        verb: input.verb,
        mode: Some(input.mode),
        expiry: Some(input.expiry),
        uses: input
            .drop
            .as_ref()
            .map(|drop| drop.uses)
            .or(input.join.as_ref().map(|join| join.uses)),
        sources: resolved.sources,
        gateway,
        shortener: input.shortener.as_ref().map(|spec| spec.origin.clone()),
        approve_on_redeem: input
            .join
            .as_ref()
            .map(|join| join.approve_on_redeem)
            .or(input.enroll.map(|enroll| enroll.approve_on_redeem))
            .unwrap_or_default(),
        join_target: match &input.join {
            Some(join) => Some(join_target(ctx, input.space, join)?),
            None => None,
        },
        guest_threads: input
            .join
            .as_ref()
            .map(|join| join.threads.clone())
            .unwrap_or_default(),
        enrollment_org: match input.enroll {
            Some(enroll) => {
                crate::link_enroll::check_spec(ctx, link, enroll, input.expiry)?;
                Some(ctx.identity()?.credential.statement.org)
            }
            None => None,
        },
        receiver: extras.receiver.clone(),
        reader: ReachClass::R3,
        admission_key: extras.admission_key,
    };
    let mut authority = rtk_links::machine::CreationAuthority {
        rights: record.policy.rights_at(ctx.principal()?, ctx.now),
        level_enabled: !record
            .policy
            .policy
            .disabled_link_levels
            .contains(&input.level),
        creator_active: true,
        creator_revocation_ids,
        source_label: info.label,
        ceiling_at: record
            .policy
            .retention_ceiling
            .map(|duration| created_at.saturating_add(duration)),
        locked: info.kind != crate::SpaceKind::Group,
        // Naming a gateway is the creator accepting its operator as a plaintext recipient.
        gateway_accepted,
        approved_scope: None,
        confirmed_scope: None,
    };
    // The preview fixes the immutable typed arguments. Nothing is activated or exported by it.
    let settings = ctx.operational()?;
    let preview = rtk_links::machine::resolve(
        spec.clone(),
        &authority,
        created_at,
        &ctx.inner.registry,
        &settings,
    )
    .map_err(mapped)?;
    authority.rights = authorize_creation(ctx, preview.declaration(), capability)?;
    let plan =
        rtk_links::machine::resolve(spec, &authority, created_at, &ctx.inner.registry, &settings)
            .map_err(mapped)?;
    if plan.declaration().expiry <= ctx.now {
        return Err(Outcome::NotFound.into());
    }
    if plan.declaration().verb == LinkVerb::JoinGuest {
        // Every member checks the same when the declaration is sequenced.
        let declaration = plan.declaration();
        let shown = crate::join_link::projection(declaration);
        crate::join_link::check_declaration(
            input.space,
            &record.policy,
            declaration,
            shown,
            ctx.now,
        )?;
    }
    Ok((plan, resolved.messages))
}

/// Why serving must end now, if it must (§13.8). `Ok(())` means it may continue; an error that
/// is not one of the three causes is a gap in what this endpoint knows, never a revocation.
#[derive(Debug)]
enum Cause {
    Burn,
    AuthorTightening,
    CreatorAuthorityLost,
}

fn serving_cause(ctx: &Ctx<'_>, d: &Declaration) -> Result<Option<Cause>> {
    crate::succession::require_ready(ctx, d.space)?;
    // A post to an existing private box only queues an incoming message
    // (§5.1, §13.8). It exports no content. Its appointed journal checks
    // the link and its creator again at redemption. New links, disclosures
    // and secret intake still require current home authority.
    if d.verb == LinkVerb::Post
        && d.level == LinkLevel::L1
        && d.receiver.as_ref().is_some_and(|r| !r.secret)
        && !crate::succession::moves(ctx.tx, d.space)?.is_empty()
    {
        crate::facts::require_appointed_feeds(ctx, d.space)?;
    } else {
        crate::facts::require_fresh_in(ctx, d.space)?;
    }
    if let rtk_proto::ApprovalScope::Resolved(sources) = &d.scope {
        for (seq, digest) in sources {
            let Some(held) = crate::receive::message(ctx.tx, d.space, *seq)?
                .filter(|held| held.reference().header_digest == *digest && held.has_content())
            else {
                return Ok(Some(Cause::Burn));
            };
            match crate::dispatch::retention_gate(ctx, held.reference())? {
                Ok(()) => {}
                Err(Outcome::TargetBurned) => return Ok(Some(Cause::Burn)),
                Err(outcome) => return Err(outcome.into()),
            }
            let Some(bytes) = crate::receive::message_body(ctx.tx, d.space, *seq)? else {
                return Ok(Some(Cause::Burn));
            };
            let body = rtk_proto::SealedBody::from_plaintext(&bytes)?;
            match source_consent(ctx, held.reference(), held.sender, &body) {
                Ok(()) => {}
                Err(error)
                    if matches!(
                        error.outcome(),
                        Outcome::DeclinedByRecipientPolicy | Outcome::QuoteDeniedByAuthor
                    ) =>
                {
                    return Ok(Some(Cause::AuthorTightening));
                }
                Err(error) => return Err(error),
            }
        }
    }
    if ctx.tx.exists(FALLEN, d.link.as_bytes())? {
        return Ok(Some(Cause::CreatorAuthorityLost));
    }
    // The creator's own authority: role rights, grants, restrictions and revocation, now.
    let record = crate::space::load(ctx.tx, d.space)?;
    let marks = crate::facts::marks_in(ctx, d.space)?;
    if d.creator_revocation_ids
        .iter()
        .any(|id| marks.revoked.contains(id))
    {
        return Ok(Some(Cause::CreatorAuthorityLost));
    }
    let rules = record.policy.rules(d.creator).unwrap_or_default();
    let rights = record.policy.rights_at(d.creator, ctx.now);
    let required = rtk_policy::Right::new(format!("link:create:{:?}", d.level))?;
    if rules.revoked
        || record.policy.policy.disabled_link_levels.contains(&d.level)
        || !rights.iter().any(|right| right.covers(&required))
        || (matches!(d.verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
            && !record.policy.holds_at(d.creator, "invite", ctx.now))
        || (d.level != LinkLevel::L0
            && d.verb == LinkVerb::View
            && !record.policy.holds_at(d.creator, "declassify", ctx.now))
    {
        return Ok(Some(Cause::CreatorAuthorityLost));
    }
    let andon = crate::andon::in_force(ctx.tx, d.space, d.creator)?;
    if andon.stop_execution {
        return Ok(Some(Cause::CreatorAuthorityLost));
    }
    Ok(None)
}

/// What the disclosure ledger cannot learn from evidence events alone about the links this
/// endpoint made (§7.10, §13.8): which ledger entry is each link's disclosure, and when serving
/// ended, so that the room's inventory counts a revoked link as revoked rather than live until
/// it would have expired.
#[derive(Default)]
pub(crate) struct LedgerLinks {
    pub bindings: BTreeMap<rtk_proto::LedgerId, LinkId>,
    pub ended: Vec<(LinkId, Timestamp)>,
}

/// The L3 operator holds no creator-side Saved record. Bind the broker-confirmed
/// declaration in the same transaction as the disclosure and signature checks.
#[cfg(feature = "gateway")]
pub(crate) fn bind_import(tx: &crate::store::Tx<'_>, d: &Declaration) -> Result<()> {
    remember_sources(tx, d)?;
    bind_ledger(tx, d)
}

// A broker diagnostic can confirm the ledger binding. Only an authenticated
// creator declaration supplies the message selection.
fn bind_ledger(tx: &crate::store::Tx<'_>, d: &Declaration) -> Result<()> {
    if let Some(previous) = ledger_links(tx, d.space)?.bindings.get(&d.ledger) {
        return if *previous == d.link {
            Ok(())
        } else {
            Err(Outcome::Fenced.into())
        };
    }
    let key = [
        d.space.as_bytes().as_slice(),
        d.ledger.as_bytes().as_slice(),
    ]
    .concat();
    let binding = (d.ledger, d.link);
    tx.put(IMPORTED, &key, &binding)
}

pub(crate) fn ledger_links(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<LedgerLinks> {
    let mut links = LedgerLinks::default();
    for (_, saved) in tx.scan::<Saved>(RECORD, &[])? {
        if saved.input.space != space {
            continue;
        }
        if let Some(creation) = &saved.creation {
            links
                .bindings
                .insert(creation.statement.record.declaration().ledger, saved.link);
        }
        if let Some(at) = saved.ended_at {
            links.ended.push((saved.link, at));
        }
    }
    for (_, (ledger, link)) in
        tx.scan::<(rtk_proto::LedgerId, LinkId)>(IMPORTED, space.as_bytes())?
    {
        if links
            .bindings
            .insert(ledger, link)
            .is_some_and(|old| old != link)
        {
            return Err(Outcome::Fenced.into());
        }
    }
    for link in links.bindings.values() {
        if let Some(row) = tx.get::<Declared>(DECLARED, link.as_bytes())?
            && row.space == space
            && let Some(at) = row.ended_at
            && !links.ended.iter().any(|(id, _)| id == link)
        {
            links.ended.push((*link, at));
        }
    }
    Ok(links)
}

impl Endpoint {
    /// Whether this endpoint recorded a confirmed automatic revocation at the refusal limit.
    pub async fn link_leaked(&self, link: LinkId) -> Result<bool> {
        self.run(move |ctx| {
            let saved = ctx.tx.get::<Saved>(RECORD, link.as_bytes())?;
            Ok(saved.is_some_and(|saved| saved.ended == Some(EndedBy::Leaked)))
        })
        .await
    }

    /// The creator's committed declaration (§20). A draft or another member's
    /// announcement cannot establish creation. Even a commit says nothing about serving now.
    pub async fn committed_link_declaration(&self, link: LinkId) -> Result<Option<Declaration>> {
        self.run(move |ctx| {
            let Some(state) = ctx.tx.get::<Saved>(RECORD, link.as_bytes())? else {
                return Ok(None);
            };
            if !state.committed || state.draft.creator != ctx.principal()? {
                return Ok(None);
            }
            if state.draft.link != link || state.draft.space != state.input.space {
                return Err(Outcome::TargetMismatch.into());
            }
            Ok(Some(state.draft))
        })
        .await
    }

    /// The space of a link this endpoint created, imported, listed or saw declared, so that
    /// an administrator can inspect and revoke another member's link (§13.8).
    pub async fn link_scope(&self, link: LinkId) -> Result<Option<SpaceId>> {
        self.run(move |ctx| {
            if let Some(reference) = ctx.tx.get::<Reference>(REFERENCE, link.as_bytes())? {
                return Ok(Some(reference.space));
            }
            Ok(ctx
                .tx
                .get::<Declared>(DECLARED, link.as_bytes())?
                .map(|declared| declared.space))
        })
        .await
    }

    /// Whether a link this endpoint created serves no more. False for one it does not know (yet).
    pub async fn link_over(&self, link: LinkId) -> Result<bool> {
        self.run(move |ctx| {
            Ok(dropbox::offer_ended(ctx, link)?
                || ctx
                    .tx
                    .get::<Saved>(RECORD, link.as_bytes())?
                    .is_some_and(|saved| saved.over(ctx.now)))
        })
        .await
    }

    /// The private holder factor of a link this endpoint created, for its creator's handoff.
    pub async fn link_credential(&self, link: LinkId) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.run(move |ctx| {
            if let Some(state) = ctx.tx.get::<Saved>(RECORD, link.as_bytes())? {
                require_level(ctx.tx, state.draft.level)?;
            }
            private_get(ctx, SECRET, link)
        })
        .await
    }

    /// A handle exists only while its space is Unlisted or Listed (§13.9).
    pub(crate) async fn require_visible_space(&self, space: SpaceId) -> Result<()> {
        if self.space_info(space).await?.discoverability == Discoverability::Private {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(())
    }

    /// Retry a live creation with the same input and passphrase. An ended link
    /// or an unsigned draft overtaken by the space label needs a new decision.
    pub async fn prepare_link(
        &self,
        input: LinkCreate,
        origin: String,
        pass: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<LinkPrepared> {
        self.prepare_link_through(input, origin, pass, None, false)
            .await
    }

    /// Plan an L3 link served through `gateway` (§13.5), as [`Endpoint::prepare_link`] plans
    /// any other. The gateway and its declaration are part of what is journaled and declared.
    pub async fn prepare_gateway_link(
        &self,
        input: LinkCreate,
        origin: String,
        gateway: rtk_links::machine::NamedGateway,
    ) -> Result<LinkPrepared> {
        self.prepare_link_through(input, origin, None, Some(gateway), false)
            .await
    }

    /// With an omitted expiry, keep the first absolute deadline across retries
    /// while someone decides. A fresh calculation cannot change the signed scope.
    pub async fn prepare_default_gateway_link(
        &self,
        input: LinkCreate,
        origin: String,
        gateway: NamedGateway,
    ) -> Result<LinkPrepared> {
        self.prepare_link_through(input, origin, None, Some(gateway), true)
            .await
    }

    /// The handoff of an L3 link this endpoint created, while it is live.
    pub async fn gateway_handoff(&self, link: LinkId) -> Result<GatewayHandoff> {
        self.run(move |ctx| {
            let state = saved(ctx, link)?;
            require_level(ctx.tx, state.draft.level)?;
            let secret = private_get(ctx, SECRET, link)?.ok_or(Outcome::NotFound)?;
            let mut lines = std::str::from_utf8(&secret)
                .map_err(|_| SdkError::from(Outcome::Malformed))?
                .split('\n');
            if lines.next() != Some(GATEWAY_SECRET) {
                return Err(Outcome::TargetMismatch.into());
            }
            let public_url = lines.next().ok_or(Outcome::Malformed)?.to_owned();
            let authorization = Zeroizing::new(lines.next().ok_or(Outcome::Malformed)?.to_owned());
            Ok(GatewayHandoff {
                public_url,
                authorization,
                creation: state.creation.ok_or(Outcome::JournalUnavailable)?,
            })
        })
        .await
    }

    async fn prepare_link_through(
        &self,
        input: LinkCreate,
        origin: String,
        pass: Option<Zeroizing<Vec<u8>>>,
        gateway: Option<rtk_links::machine::NamedGateway>,
        default_expiry: bool,
    ) -> Result<LinkPrepared> {
        // A space handle advertises the space's current admission key (§13.9).
        let admission_key = if input.level == LinkLevel::L0 {
            self.require_visible_space(input.space).await?;
            Some(self.admission_public_key(input.space).await?.public)
        } else {
            None
        };
        self.run_changed(move |ctx| {
            require_level(ctx.tx, input.level)?;
            if crate::space::load(ctx.tx, input.space)?
                .policy
                .policy
                .disabled_link_levels
                .contains(&input.level)
            {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Disclosure,
                    "space disabled this link level",
                    space = input.space,
                    level = input.level
                );
                return Err(Outcome::PolicyDenied.into());
            }
            if input.messages.len() > 256
                || input.rights.len() > 64
                || input
                    .messages
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>()
                    .len()
                    != input.messages.len()
                || (input.level != LinkLevel::L2 && pass.is_some())
                || input.expiry <= ctx.now
            {
                return Err(Outcome::Malformed.into());
            }
            check_shape(&input, gateway.is_some())?;
            let origin = rtk_net::Origin::parse(&origin)?.as_str().to_owned();
            let digest = match &gateway {
                None => rtk_proto::tagged_digest(
                    "ratatoskr.sdk.link-create-intent/1",
                    &(ctx.inner.device, &input, &origin),
                )?,
                Some(gateway) if default_expiry => {
                    let mut intent = input.clone();
                    intent.expiry = Timestamp::from_millis(0);
                    rtk_proto::tagged_digest(
                        "ratatoskr.sdk.gateway-link-default-intent/1",
                        &(ctx.inner.device, &intent, &origin, gateway),
                    )?
                }
                Some(gateway) => rtk_proto::tagged_digest(
                    "ratatoskr.sdk.gateway-link-create-intent/1",
                    &(ctx.inner.device, &input, &origin, gateway),
                )?,
            };
            if let Some(link) = ctx.tx.get::<LinkId>(CREATE_INTENT, &digest)?
                && let Some(old) = ctx.tx.get::<Saved>(RECORD, link.as_bytes())?
            {
                // A signed creation may be at the broker already. Resolve that
                // attempt even if the space changed while its reply was in flight.
                if old.over(ctx.now) || (old.creation.is_none() && old.handle.is_none()
                    && old.draft.source_label != crate::space::info(ctx, input.space)?.label)
                {
                    if !old.over(ctx.now) {
                        record_ended(ctx, input.space, link, EndedBy::Invalidated)?;
                    }
                    rtk_env::log::note!(Info, rtk_env::log::Step::Disclosure,
                        "planning a fresh link because its predecessor ended or the unsigned label changed",
                        space = input.space, ended = old.over(ctx.now));
                } else {
                if let Some(pass) = pass
                    && private_get(ctx, PASSPHRASE, link)?
                        .as_deref()
                        .map(|bytes| bytes.as_slice())
                        != Some(pass.as_slice())
                {
                    return Err(Outcome::CasConflict.into());
                }
                return Ok(LinkPrepared {
                    link,
                    request: old.request,
                    declaration: old.draft,
                });
                }
            }
            if ctx.tx.scan::<Saved>(RECORD, &[])?.len() >= MAX_LINKS {
                return Err(Outcome::Overloaded.into());
            }
            if input.level == LinkLevel::L2 {
                passphrase(pass.as_ref().map(|b| Zeroizing::new(b.to_vec())))?
                    .ok_or(Outcome::PolicyDenied)?;
            }
            // Whoever redeems a ticket may know nobody here, and believes the creator only by the
            // log's word on this device: without it nobody could ever use the link.
            if matches!(input.verb, LinkVerb::JoinGuest | LinkVerb::Enroll) {
                crate::IdentityCard::own_proven(ctx)?;
            }
            let named = dropbox::named_receiver(ctx, &input)?;
            let link = named
                .as_ref()
                .map_or_else(|| LinkId::from_bytes(ctx.random()), |(link, _)| *link);
            // A named receiver's signed offer fixes the ID. It cannot
            // be reused for a second declaration.
            if ctx.tx.exists(RECORD, link.as_bytes())? {
                return Err(Outcome::CasConflict.into());
            }
            let request = RequestId::from_bytes(ctx.random());
            let capability = mint_own_capability(ctx, input.space, required_rights(&input)?)?;
            let created_at = ctx.now;
            let receiver = if let Some((_, receiver)) = named {
                Some(receiver)
            } else if input.verb == LinkVerb::Post {
                let secret = input.drop.as_ref().and_then(|d| d.secret_receiver.clone());
                Some(match secret {
                    Some(receiver) => {
                        if !receiver.secret || receiver.principal != ctx.principal()? {
                            return Err(Outcome::PolicyDenied.into());
                        }
                        receiver
                    }
                    None => dropbox::new_receiver(ctx, link)?,
                })
            } else {
                None
            };
            let extras = Extras {
                receiver,
                admission_key,
            };
            if let Some(gateway) = &gateway {
                ctx.tx.put(GATEWAY, link.as_bytes(), gateway)?;
            }
            let (creation, _) = plan(
                ctx,
                &input,
                link,
                created_at,
                &capability,
                rtk_proto::LedgerId::from_bytes([0; 16]),
                &extras,
            )?;
            let draft = creation.declaration().clone();
            let mut value = Saved {
                input,
                origin: origin.clone(),
                link,
                request,
                created_at,
                capability,
                draft: draft.clone(),
                request_outbox: None,
                control: None,
                creation: None,
                handle: None,
                extras,
                committed: false,
                ended: None,
                ended_at: None,
            };
            value.request_outbox = Some(queue_creation_request(ctx, &value)?);
            if let Some(pass) = pass {
                private_put(ctx, PASSPHRASE, link, &pass)?;
            }
            ctx.tx.put(
                REFERENCE,
                link.as_bytes(),
                &Reference {
                    space: value.input.space,
                    origin,
                },
            )?;
            ctx.tx.put(RECORD, link.as_bytes(), &value)?;
            ctx.tx.put(CREATE_INTENT, &digest, &link)?;
            Ok(LinkPrepared {
                link,
                request,
                declaration: draft,
            })
        })
        .await
    }
}

fn queue_creation_request(ctx: &mut Ctx<'_>, state: &Saved) -> Result<crate::OutboxId> {
    let record = crate::space::load(ctx.tx, state.input.space)?;
    let (outbox, _) = crate::ops::queue_request(
        ctx,
        crate::RequestSpec {
            space: state.input.space,
            thread: record.main_thread,
            op: format!("link:create:{:?}", state.input.level),
            args: rtk_codec::to_vec(&state.draft)?,
            capability: state.capability.clone(),
            deadline: state
                .input
                .expiry
                .min(ctx.now.saturating_add(DurationMs::from_mins(10))),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        },
        None,
        Some(state.request),
        false,
    )?;
    Ok(outbox)
}

/// The link creation's external boundary: the broker's durable creation, keyed by the link ID.
struct CreationSystem<'a> {
    client: &'a BrokerClient,
    link: LinkId,
    target: String,
    origin: String,
    draft: Declaration,
}

impl crate::ExternalSystem for CreationSystem<'_> {
    fn declaration(&self) -> crate::ExternalDeclaration {
        crate::ExternalDeclaration {
            durable_external_keys: true,
            external_lookup: true,
            external_retention: defaults::DEDUP_RETENTION,
            duplicate_tolerant: false,
        }
    }

    fn target(&self) -> &str {
        &self.target
    }

    fn disclosure(&self) -> Option<crate::Disclosure> {
        let object = rtk_links::machine::disclosed_object(&self.draft);
        Some(crate::Disclosure {
            object,
            path: rtk_proto::DisclosurePath::Link(self.draft.level),
            recipient_class: if self.draft.level == LinkLevel::L3 {
                rtk_proto::RecipientClass::Gateway
            } else {
                rtk_proto::RecipientClass::LinkHolders
            },
            host_operated: self
                .draft
                .gateway
                .as_ref()
                .is_some_and(|g| !g.declaration.independent()),
            expiry: Some(self.draft.expiry),
        })
    }

    async fn call(&self, permit: &crate::EffectPermit, op: &str, args: &[u8]) -> crate::CallResult {
        match self.execute(*permit, op.to_owned(), args.to_vec()).await {
            Ok(()) => crate::CallResult::Done(crate::ExternalResponse {
                status: Some(201),
                body: self.link.as_bytes().to_vec(),
            }),
            Err(error) => crate::CallResult::local_error(error),
        }
    }

    async fn lookup(&self, _permit: &crate::EffectPermit) -> crate::LookupAnswer {
        match self
            .client
            .link_get(self.draft.space, self.link, self.origin.clone())
            .await
        {
            Ok(info) if semantic_declaration(&info.declaration) == self.draft => {
                crate::LookupAnswer::Found(crate::ExternalResponse {
                    status: Some(200),
                    body: self.link.as_bytes().to_vec(),
                })
            }
            Err(error) if error.outcome() == Outcome::NotFound => crate::LookupAnswer::NotFound,
            _ => crate::LookupAnswer::Unknown,
        }
    }
}

impl CreationSystem<'_> {
    async fn execute(&self, permit: crate::EffectPermit, op: String, args: Vec<u8>) -> Result<()> {
        let link = self.link;
        let target = self.target.clone();
        let (messages, already) = self
            .client
            .endpoint
            .run({
                let (op, args, target) = (op.clone(), args.clone(), target.clone());
                move |ctx| {
                    crate::effect::verify_local_permit(ctx, &permit, &op, &args, &target)?;
                    let state = saved(ctx, link)?;
                    let (_, _) = crate::effect::local_attempt_event(ctx, &permit)?;
                    let (plan, messages) = plan(
                        ctx,
                        &state.input,
                        link,
                        state.created_at,
                        &state.capability,
                        permit.disclosure.ok_or(Outcome::PolicyDenied)?,
                        &state.extras,
                    )?;
                    if state.ended.is_some()
                        || semantic_declaration(plan.declaration()) != state.draft
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    Ok((messages, state.creation.is_some()))
                }
            })
            .await?;
        // Attachment bytes are read (and authenticated) before the sealing transaction, which
        // cannot await the blob store.
        let mut contents: Vec<Vec<Vec<u8>>> = Vec::new();
        if !already {
            let mut remaining = rtk_links::snapshot::MAX_CONTENT as u64;
            for (message, ..) in &messages {
                let count = self
                    .client
                    .endpoint
                    .run({
                        let message = *message;
                        move |ctx| {
                            let bytes =
                                crate::receive::message_body(ctx.tx, message.space, message.seq)?
                                    .ok_or(Outcome::TargetBurned)?;
                            Ok(rtk_proto::SealedBody::from_plaintext(&bytes)?
                                .attachments
                                .len())
                        }
                    })
                    .await?;
                let mut message_contents = Vec::new();
                for index in 0..count {
                    let content = self
                        .client
                        .endpoint
                        .read_attachment(*message, index, remaining, self.client)
                        .await?;
                    remaining = remaining
                        .checked_sub(content.len() as u64)
                        .ok_or(Outcome::Overloaded)?;
                    message_contents.push(content.to_vec());
                }
                contents.push(message_contents);
            }
        }
        let (creation, control) = self
            .client
            .endpoint
            .run_changed(move |ctx| {
                crate::effect::verify_local_permit(ctx, &permit, &op, &args, &target)?;
                let mut state = saved(ctx, link)?;
                let (event, position) = crate::effect::local_attempt_event(ctx, &permit)?;
                let (plan, _) = plan(
                    ctx,
                    &state.input,
                    link,
                    state.created_at,
                    &state.capability,
                    permit.disclosure.ok_or(Outcome::PolicyDenied)?,
                    &state.extras,
                )?;
                if state.ended.is_some() || semantic_declaration(plan.declaration()) != state.draft
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                if let Some(creation) = state.creation {
                    return Ok((creation, state.control.ok_or(Outcome::JournalUnavailable)?));
                }
                let mut ledger = rtk_labels::DisclosureLedger::new(state.input.space);
                ledger
                    .replay_for_exported_object(
                        event.clone(),
                        rtk_labels::ledger::ExportedObjectId::Link(link),
                        position,
                        &mut rtk_labels::LabelHistory::new(),
                    )
                    .map_err(mapped)?;
                let key = crate::request::effect_key(ctx.tx, state.input.space, state.request)?;
                // The runner checked each named approval and its human ceremony and consumed
                // the threshold with this very attempt. Its typed arguments are state.draft,
                // matched above except for the newly allocated ledger slot.
                let plan = if state.input.level == LinkLevel::L3 {
                    if event.approvals().is_empty() {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    let confirmed = plan.declaration().confirmation_scope().map_err(mapped)?;
                    let scope = plan.declaration().scope.digest()?;
                    plan.authorize(Some(confirmed), Some(scope))
                        .map_err(mapped)?
                } else {
                    plan.authorize(None, None).map_err(mapped)?
                };
                let active = activate_runner(plan, &ledger, &key, &op, &args, &target, ctx.now)
                    .map_err(mapped)?;
                let declaration = active.declaration().clone();
                let pass = passphrase(private_get(ctx, PASSPHRASE, link)?)?;
                let cost = rtk_crypto::Argon2Params::chosen(&ctx.bounds()?);
                let options = pass.as_ref().map(|pass| (pass, cost));
                let fragment =
                    rtk_links::urls::Fragment::generate(rtk_net::Origin::parse(&state.origin)?);
                // An L3 link's factor is a generated credential the gateway checks; no box is
                // stored at the broker (§13.5).
                let bearer = (declaration.level == LinkLevel::L3)
                    .then(|| rtk_links::machine::GatewayCredential::generate(ctx.rng));
                let manifest = match &state.input.join {
                    Some(join) => projected(ctx, declaration.space, join)?,
                    None => None,
                };
                let row = match (declaration.level, declaration.verb) {
                    (LinkLevel::L3, _) => rtk_links::machine::NewLink::new(
                        active,
                        None,
                        bearer.as_ref().map(|bearer| bearer.verifier()),
                    )
                    .map_err(mapped)?,
                    // A space handle serves instructions only: no box, no key (§13.5).
                    (LinkLevel::L0, _) => {
                        rtk_links::machine::NewLink::new(active, None, None).map_err(mapped)?
                    }
                    // A drop box serves the receiver descriptor with its bearer factor.
                    (_, LinkVerb::Post) => {
                        let boxed = rtk_links::dropbox::seal_box(
                            &declaration,
                            &fragment,
                            options,
                            ctx.inner.keys().signing(),
                            ctx.rng,
                        )
                        .map_err(mapped)?;
                        rtk_links::machine::NewLink::dropbox(active, boxed).map_err(mapped)?
                    }
                    // The creator seals the appendable ticket and its provenance together.
                    (_, LinkVerb::JoinGuest | LinkVerb::Enroll) => {
                        let content = match state.input.enroll {
                            Some(enroll) => crate::link_enroll::content(ctx, &declaration, enroll)?,
                            None => crate::link_join::ticket_content(ctx, &declaration)?,
                        };
                        let ticket = rtk_links::ticket::seal_box(
                            &declaration,
                            &fragment,
                            options,
                            provenance(&declaration, None),
                            &content,
                            ctx.inner.keys().signing(),
                            ctx.rng,
                        )
                        .map_err(mapped)?;
                        rtk_links::machine::NewLink::ticket(active, ticket).map_err(mapped)?
                    }
                    _ => {
                        let (kind, content) =
                            box_content(&state.input, &declaration.skipped, &messages, &contents)?;
                        let ciphertext = rtk_links::linkbox::seal(
                            &fragment,
                            options,
                            provenance(&declaration, Some(kind)),
                            &content,
                            ctx.inner.keys().signing(),
                            ctx.rng,
                        )
                        .map_err(mapped)?;
                        rtk_links::machine::NewLink::view(active, ciphertext, kind)
                            .map_err(mapped)?
                    }
                };
                if let Some(bearer) = &bearer {
                    let handoff = Zeroizing::new(
                        format!(
                            "{GATEWAY_SECRET}\n{}\n{}",
                            public_url(&declaration, &state.origin)?,
                            bearer.authorization().as_str()
                        )
                        .into_bytes(),
                    );
                    private_put(ctx, SECRET, link, &handoff)?;
                } else if declaration.level != LinkLevel::L0 {
                    let credential = LinkCredential {
                        space: declaration.space,
                        link,
                        public_url: public_url(&declaration, &state.origin)?,
                        fragment,
                    };
                    private_put(ctx, SECRET, link, &credential.export()?)?;
                }
                // The declaration is queued now and the broker is asked only once it is in the
                // space (§13.8, below): the creation request carries the canonical declaration
                // as the broker's durable record that it was made. The room's copy is sealed
                // by the space's group and travels the ordinary outbox.
                let record = crate::space::load(ctx.tx, declaration.space)?;
                // A join link changes who may enter, so it is a signed document of the space's
                // state (docs/notes/join-links.md).
                let announcement = if declaration.verb == LinkVerb::JoinGuest {
                    crate::join_link::created(ctx, &declaration, manifest)?
                } else {
                    declaration.control_message().map_err(mapped)?
                };
                let control = crate::outbox::queue(
                    ctx,
                    Compose::new(
                        declaration.space,
                        record.main_thread,
                        Payload::Control(announcement),
                    ),
                )?;
                let creation = row
                    .into_request(
                        rtk_codec::to_vec(&declaration)?,
                        event,
                        ctx.inner.keys().signing(),
                    )
                    .map_err(mapped)?;
                state.control = Some(control);
                state.creation = Some(creation.clone());
                ctx.tx.put(RECORD, link.as_bytes(), &state)?;
                Ok((creation, control))
            })
            .await?;
        // The declaration is in the room before the broker is asked to serve the link.
        self.client
            .wait_accepted(control, WAIT)
            .await
            .map_err(|_| SdkError::from(Outcome::OutcomeUnknown { reason: None }))?;
        // Every byte beyond this point is ciphertext or public metadata. A transport failure
        // is ambiguous: the runner queries the durable link ID before any retry.
        // Under `link.l3` the same operation is served by the broker's gateway handler.
        let frame = self
            .client
            .domain_request(
                capability(self.draft.level)?,
                wire::CREATE.into(),
                creation.statement.clone(),
            )
            .await
            .map_err(|error| match error.outcome() {
                // The broker answered and refused: the link was not created.
                Outcome::TimedOut | Outcome::TargetUnavailable | Outcome::OutcomeUnknown { .. } => {
                    SdkError::from(Outcome::OutcomeUnknown { reason: None })
                }
                _ => error,
            })?;
        let returned: LinkId = rtk_codec::from_slice(&frame.body)
            .map_err(|_| SdkError::from(Outcome::OutcomeUnknown { reason: None }))?;
        if returned != link {
            return Err(Outcome::OutcomeUnknown { reason: None }.into());
        }
        self.client
            .endpoint
            .run_changed(move |ctx| {
                let mut state = saved(ctx, link)?;
                state.committed = true;
                ctx.tx.put(RECORD, link.as_bytes(), &state)
            })
            .await
            .map_err(|_| SdkError::from(Outcome::OutcomeUnknown { reason: None }))?;
        Ok(())
    }
}

/// The level and the corresponding reader mechanism selected for this link (§17.4).
pub(crate) fn require_level(tx: &crate::store::Tx<'_>, level: LinkLevel) -> Result<()> {
    crate::withdrawal::require_named(tx, wire::capability(level))?;
    crate::withdrawal::require_named(
        tx,
        match level {
            LinkLevel::L0 => "reach.r0",
            LinkLevel::L1 | LinkLevel::L2 => "reach.r2",
            LinkLevel::L3 => "reach.r1",
        },
    )
}

pub(crate) fn capability(level: LinkLevel) -> Result<CapabilityId> {
    wire::capability(level)
        .parse()
        .map_err(|_| Outcome::Malformed.into())
}

/// What the creating device signs about a box it seals.
fn provenance(
    declaration: &Declaration,
    view_kind: Option<ViewKind>,
) -> rtk_links::linkbox::Provenance {
    rtk_links::linkbox::Provenance {
        link: declaration.link,
        creator: declaration.creator,
        device: declaration.device,
        created_at: declaration.created_at,
        source_label: declaration.source_label,
        level: declaration.level,
        view_kind,
        content_digest: [0; 32],
    }
}

/// The content of a box: a snapshot of the included messages, or for a paste the one
/// attachment's bytes exactly.
fn box_content(
    input: &LinkCreate,
    skipped: &[MessageRef],
    messages: &[Included],
    contents: &[Vec<Vec<u8>>],
) -> Result<(ViewKind, Zeroizing<Vec<u8>>)> {
    if input.paste {
        let [(.., body)] = messages else {
            return Err(Outcome::PolicyDenied.into());
        };
        let [content] = contents else {
            return Err(Outcome::PolicyDenied.into());
        };
        let [bytes] = content.as_slice() else {
            return Err(Outcome::PolicyDenied.into());
        };
        let _ = body;
        return Ok((ViewKind::Paste, Zeroizing::new(bytes.clone())));
    }
    let mut snapshot = Snapshot {
        messages: Vec::new(),
        skipped: skipped.to_vec(),
    };
    for ((message, author, delegate, thread, at, body), content) in messages.iter().zip(contents) {
        if content.len() != body.attachments.len() {
            return Err(Outcome::Malformed.into());
        }
        snapshot.messages.push(SnapshotMessage {
            message: *message,
            author: *author,
            on_behalf_of: *delegate,
            thread: *thread,
            at: *at,
            payload: body.payload.clone(),
            reply_to: body.reply_to,
            refs: body.refs.clone(),
            attachments: body
                .attachments
                .iter()
                .zip(content)
                .map(|(attachment, bytes)| SnapshotAttachment {
                    name: attachment.name.clone(),
                    media_type: attachment.media_type.clone(),
                    size: attachment.size,
                    content: bytes.clone(),
                })
                .collect(),
        });
    }
    Ok((
        ViewKind::Snapshot,
        Zeroizing::new(snapshot.encode().map_err(mapped)?),
    ))
}

impl BrokerClient {
    /// A space handle advertises the space's current admission key (§13.9). A space that has
    /// none yet (or whose holders changed since it was made) gets its creator's receiving key
    /// published, the key rotated and the card brought in line before the handle is planned. These
    /// are the steps of [`Endpoint::maintain_admission_keys`], which may be under way already. A
    /// rotation that cannot complete fails closed with the key's own outcome.
    pub async fn ensure_admission_key(&self, space: SpaceId) -> Result<()> {
        self.endpoint.require_visible_space(space).await?;
        let steps = async {
            let mut changes = self.endpoint.changes();
            loop {
                changes.borrow_and_update();
                match self.endpoint.maintain_admission_key(self, space).await? {
                    Step::Idle => return Ok(()),
                    Step::Receiver | Step::Rotate | Step::Card => continue,
                    Step::Applied(control) => {
                        self.wait_accepted(control, WAIT).await?;
                    }
                    Step::Unheard => self.flush(),
                }
                // What it waits for counts once this endpoint has read it.
                let read = changes.changed();
                let _ = tokio::time::timeout(std::time::Duration::from_millis(200), read).await;
            }
        };
        // A queued control is only a prerequisite. There is no link yet.
        match tokio::time::timeout(WAIT, steps).await {
            Err(_) | Ok(Err(SdkError::Outcome(Outcome::DurablyQueued))) => {
                return Err(Outcome::TimedOut.into());
            }
            Ok(result) => result?,
        }
        self.endpoint.admission_public_key(space).await.map(drop)
    }

    /// Queue one question for the space and offer an eligible human creator
    /// the same ceremony directly. The runner checks the answers again at commit.
    async fn gateway_approval(&self, space: SpaceId, request: RequestId) -> Result<()> {
        let (question, own, expiry) = self
            .endpoint
            .run_changed(move |ctx| {
                let held = crate::request::require(ctx.tx, space, request)?;
                if held.op != "link:create:L3"
                    || held.requester != ctx.principal()?
                    || ctx.now >= held.deadline
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                let record = crate::space::load(ctx.tx, space)?;
                let ask = crate::ops::held_question(ctx, &held)?;
                match crate::approval::plan(ctx, &record, &held, &held.op, &ask.args) {
                    Ok(_) => return Ok((None, None, held.deadline)),
                    Err(error) if error.outcome() == Outcome::PolicyDenied => {}
                    Err(error) => return Err(error),
                }
                let excluded = crate::approval::excluded_requester(&record, &held);
                let people = crate::approval::named_people(ctx, &record, excluded.as_slice())?;
                let threshold = record.policy.approval_threshold.max(1);
                if people.len() < threshold {
                    rtk_env::log::note!(
                        Refused,
                        rtk_env::log::Step::Disclosure,
                        "too few human gateway approvers",
                        space,
                        request,
                        threshold,
                        eligible = people.len()
                    );
                    return Err(Outcome::PolicyDenied.into());
                }
                let audience = crate::approval::asked_of(ctx, space, &ask.payload())?;
                let own = people.contains(&held.requester)
                    && ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Human
                    && !crate::approval::decided(ctx, &record, &ask, &audience, held.requester)?;
                let key = crate::request::key(space, request);
                let sent = ctx
                    .tx
                    .get::<crate::OutboxId>("gateway-link-question", &key)?;
                let question = if let Some(id) = sent {
                    id
                } else {
                    let id = crate::ops::queue_question(
                        ctx,
                        space,
                        ask.thread,
                        ask.payload(),
                        audience,
                    )?;
                    ctx.tx.put("gateway-link-question", &key, &id)?;
                    rtk_env::log::note!(
                        Debug,
                        rtk_env::log::Step::Disclosure,
                        "queued gateway approval for resolved scope",
                        space,
                        request,
                        threshold
                    );
                    id
                };
                Ok((Some(question), own.then_some(ask), held.deadline))
            })
            .await?;
        let Some(question) = question else {
            return Ok(());
        };
        self.wait_accepted(question, WAIT).await?;
        if let Some(ask) = own {
            self.endpoint
                .approve(ask, rtk_proto::ApprovalDecision::Approve, expiry)
                .await?;
        }
        Err(Outcome::DurablyQueued.into())
    }

    /// Create a prepared link: wait for its typed request to be accepted, claim and run it
    /// under the EffectRunner, and return the live link with its private factor.
    pub async fn create_link(&self, link: LinkId) -> Result<LinkCreated> {
        let state = self
            .endpoint
            .run(move |ctx| {
                let state = saved(ctx, link)?;
                require_level(ctx.tx, state.input.level)?;
                Ok(state)
            })
            .await?;
        let space = state.input.space;
        // What may already stand at the broker is looked up, whatever it knows of the right by now.
        if !state.committed && state.creation.is_none() && state.handle.is_none() {
            self.await_link_right(space, state.input.level).await?;
        }
        if state.input.level == LinkLevel::L0 {
            return self.create_handle(link, state).await;
        }
        let system = CreationSystem {
            client: self,
            link,
            target: public_url(&state.draft, &state.origin)?,
            origin: state.origin.clone(),
            draft: state.draft.clone(),
        };
        let runner = crate::EffectRunner::new(self.endpoint.clone());
        if !state.committed {
            self.wait_accepted(
                state.request_outbox.ok_or(Outcome::JournalUnavailable)?,
                WAIT,
            )
            .await?;
            if state.input.level == LinkLevel::L3
                && runner.standing(space, state.request).await? == crate::EffectStanding::NotDone
            {
                self.gateway_approval(space, state.request).await?;
            }
            self.ensure_claim(&runner, space, state.request).await?;
        }
        let outcome = match runner.run(self, space, state.request, &system).await {
            Ok(outcome) => outcome,
            Err(error) => {
                // Once the exact creation object is staged, a local persistence failure cannot
                // establish that the broker never created the link.
                let contacted = self
                    .endpoint
                    .run(move |ctx| {
                        let held = saved(ctx, link)?;
                        Ok(held.committed || held.creation.is_some())
                    })
                    .await;
                return match contacted {
                    Ok(false) => Err(error),
                    _ => Err(Outcome::OutcomeUnknown { reason: None }.into()),
                };
            }
        };
        match outcome {
            crate::EffectOutcome::Done { .. } | crate::EffectOutcome::DoneWithoutAnswer { .. } => {}
            crate::EffectOutcome::Recovered { record }
                if record.statement.status == rtk_proto::OutcomeStatus::Done => {}
            crate::EffectOutcome::OutcomeUnknown { reason } => {
                return Err(Outcome::OutcomeUnknown { reason }.into());
            }
            crate::EffectOutcome::FailedDefinite {
                earlier_open: true, ..
            } => return Err(Outcome::OutcomeUnknown { reason: None }.into()),
            crate::EffectOutcome::FailedDefinite { response, .. } => {
                let text = std::str::from_utf8(&response.body)
                    .map_err(|_| SdkError::from(Outcome::PolicyDenied))?;
                return Err(text
                    .parse::<Outcome>()
                    .unwrap_or(Outcome::PolicyDenied)
                    .into());
            }
            _ => return Err(Outcome::PolicyDenied.into()),
        }
        let summary = self.link_get(space, link, state.origin.clone()).await?;
        let credential = self
            .endpoint
            .run_changed(move |ctx| {
                let mut state = saved(ctx, link)?;
                state.committed = true;
                ctx.tx.put(RECORD, link.as_bytes(), &state)?;
                private_get(ctx, SECRET, link)
            })
            .await?;
        Ok(LinkCreated {
            summary,
            credential,
        })
    }

    /// Wait until the broker knows that this member may make links of `level`. A role gives the right
    /// in the space's sealed policy, and the broker, which asks for it too, hears of that from a
    /// device that may tell it. Until then it would refuse the link.
    async fn await_link_right(&self, space: SpaceId, level: LinkLevel) -> Result<()> {
        let until = tokio::time::Instant::now() + RIGHT_WAIT;
        let mut changes = self.endpoint.changes();
        loop {
            changes.borrow_and_update();
            let known = self
                .endpoint
                .run(move |ctx| {
                    let right = format!("link:create:{level:?}");
                    let record = crate::space::load(ctx.tx, space)?;
                    let me = ctx.principal()?;
                    if !crate::authority::may(ctx, &record, me, &rtk_policy::Right::new(&right)?)? {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    Ok(ctx
                        .tx
                        .get::<rtk_broker::SpacePolicy>(
                            crate::join::BROKER_POLICY,
                            space.as_bytes(),
                        )?
                        .is_none_or(|held| {
                            rtk_broker::policy::holds(&held.rights_at(me, ctx.now), &right)
                        }))
                })
                .await?;
            // Where this device may tell the broker itself, nobody else has to.
            if known
                || matches!(
                    self.endpoint.align_broker_rights(self, space).await,
                    Ok(true)
                )
            {
                return Ok(());
            }
            if tokio::time::timeout_at(until, changes.changed())
                .await
                .is_err()
            {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Policy,
                    "the broker was not told of the right to make this link",
                    space,
                    outcome = Outcome::PolicyInputStale
                );
                return Err(SdkError::LinkRightUntold);
            }
        }
    }

    /// Hold the claim on a creation request: this device's own unexpired claim stands, another
    /// device's is fenced, and a lapsed one is taken over at the next generation.
    async fn ensure_claim(
        &self,
        runner: &crate::EffectRunner,
        space: SpaceId,
        request: RequestId,
    ) -> Result<()> {
        let claim = self
            .endpoint
            .run(move |ctx| Ok(crate::request::require(ctx.tx, space, request)?.claim))
            .await?;
        match claim {
            Some(claim)
                if claim.device == self.endpoint.device()
                    && claim.expires() > self.endpoint.now() => {}
            Some(claim) if claim.expires() > self.endpoint.now() => {
                return Err(Outcome::Fenced.into());
            }
            Some(claim) => {
                runner
                    .claim(
                        self,
                        space,
                        request,
                        Generation(claim.generation.0.checked_add(1).ok_or(Outcome::Fenced)?),
                    )
                    .await?
            }
            None => runner.claim(self, space, request, Generation(1)).await?,
        }
        Ok(())
    }

    /// Create an L0 handle (§13.5). Its operation is registered as an E1 request, which is the
    /// broker's own transaction: it has no attempt to journal and discloses no content. The
    /// order that matters still holds: the typed request is accepted, the sealed declaration is
    /// accepted into the room, and only then is the broker asked to serve the handle.
    async fn create_handle(&self, link: LinkId, state: Saved) -> Result<LinkCreated> {
        let space = state.input.space;
        self.wait_accepted(
            state.request_outbox.ok_or(Outcome::JournalUnavailable)?,
            WAIT,
        )
        .await?;
        if state.committed {
            let summary = self.link_get(space, link, state.origin.clone()).await?;
            return Ok(LinkCreated {
                summary,
                credential: None,
            });
        }
        let (creation, control) = self
            .endpoint
            .run_changed(move |ctx| {
                let mut state = saved(ctx, link)?;
                if let Some(creation) = state.handle.clone() {
                    return Ok((creation, state.control.ok_or(Outcome::JournalUnavailable)?));
                }
                let (plan, _) = plan(
                    ctx,
                    &state.input,
                    link,
                    state.created_at,
                    &state.capability,
                    rtk_links::machine::handle_ledger(link),
                    &state.extras,
                )?;
                let plan = plan.authorize(None, None).map_err(mapped)?;
                if plan.operation().effect_class != EffectClass::E1
                    || state.ended.is_some()
                    || semantic_declaration(plan.declaration()) != state.draft
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                let active = plan.activate_handle().map_err(mapped)?;
                let declaration = active.declaration().clone();
                let record = crate::space::load(ctx.tx, space)?;
                let control = crate::outbox::queue(
                    ctx,
                    Compose::new(
                        space,
                        record.main_thread,
                        Payload::Control(declaration.control_message().map_err(mapped)?),
                    ),
                )?;
                let creation = rtk_links::machine::NewLink::new(active, None, None)
                    .map_err(mapped)?
                    .into_handle_request(
                        rtk_codec::to_vec(&declaration)?,
                        ctx.inner.keys().signing(),
                    )
                    .map_err(mapped)?;
                state.handle = Some(creation.clone());
                state.control = Some(control);
                ctx.tx.put(RECORD, link.as_bytes(), &state)?;
                Ok((creation, control))
            })
            .await?;
        self.wait_accepted(control, WAIT)
            .await
            .map_err(|_| SdkError::from(Outcome::OutcomeUnknown { reason: None }))?;
        let frame = self
            .domain_request(
                capability(LinkLevel::L0)?,
                wire::CREATE_HANDLE.into(),
                creation.statement.clone(),
            )
            .await
            .map_err(|error| match error.outcome() {
                Outcome::TimedOut | Outcome::TargetUnavailable | Outcome::OutcomeUnknown { .. } => {
                    SdkError::from(Outcome::OutcomeUnknown { reason: None })
                }
                _ => error,
            })?;
        let returned: LinkId = rtk_codec::from_slice(&frame.body)
            .map_err(|_| SdkError::from(Outcome::OutcomeUnknown { reason: None }))?;
        if returned != link {
            return Err(Outcome::OutcomeUnknown { reason: None }.into());
        }
        self.endpoint
            .run_changed(move |ctx| {
                let mut state = saved(ctx, link)?;
                state.committed = true;
                ctx.tx.put(RECORD, link.as_bytes(), &state)
            })
            .await
            .map_err(|_| SdkError::from(Outcome::OutcomeUnknown { reason: None }))?;
        let summary = self.link_get(space, link, state.origin.clone()).await?;
        Ok(LinkCreated {
            summary,
            credential: None,
        })
    }

    /// One link's metadata from the broker: its state, and the fetches and redemptions it saw.
    pub async fn link_get(
        &self,
        space: SpaceId,
        link: LinkId,
        origin: String,
    ) -> Result<LinkSummary> {
        let info = self.link_info(space, link).await?;
        if info.redemptions > 0 {
            self.link_observations(space, link).await?;
        }
        summary(info, &origin)
    }

    async fn link_info(
        &self,
        space: SpaceId,
        link: LinkId,
    ) -> Result<rtk_links::endpoint::LinkInfo> {
        let level = self.link_level(space, link).await?;
        let frame = self
            .domain_request(
                capability(level)?,
                wire::GET.into(),
                wire::LinkQuery { space, link },
            )
            .await?;
        let info: rtk_links::endpoint::LinkInfo = rtk_codec::from_slice(&frame.body)?;
        if info.declaration.space != space || info.declaration.link != link {
            return Err(Outcome::TargetMismatch.into());
        }
        Ok(info)
    }

    /// Current room indicator (§13.8). Ask the sequencer directly, even on a first
    /// read after joining. A declaration in a Welcome or a control is no proof of serving.
    pub async fn link_inventory(&self, space: SpaceId) -> Result<BTreeMap<LinkId, wire::LiveLink>> {
        let nonce = self
            .endpoint
            .run(move |ctx| {
                crate::space::load(ctx.tx, space)?;
                Ok(ctx.random())
            })
            .await?;
        let frame = self
            .domain_request(
                capability(LinkLevel::L1)?,
                wire::INVENTORY.into(),
                wire::InventoryQuery { space, nonce },
            )
            .await?;
        let signed: Signed<wire::LinkInventory> = rtk_codec::from_slice_with_limits(
            &frame.body,
            rtk_codec::Limits {
                max_seq_len: rtk_links::serving::MAX_SPACE_LINKS,
                ..rtk_codec::Limits::DEFAULT
            },
        )?;
        self.endpoint
            .run(move |ctx| {
                let inventory = signed.verify(&crate::sequencer::key(ctx, space)?)?;
                if inventory.space != space || inventory.nonce != nonce {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let mut live = signed.statement.live;
                live.retain(|_, item| item.expiry > ctx.now);
                for (&link, item) in &live {
                    remember_link(ctx, space, link, item.creator, item.level)?;
                }
                Ok(live)
            })
            .await
    }

    /// The space's links of every level, in ID order after `after`, at most `limit`.
    pub async fn link_list(
        &self,
        space: SpaceId,
        after: Option<LinkId>,
        limit: u16,
        origin: String,
    ) -> Result<Vec<LinkSummary>> {
        if !(1..=256).contains(&limit) {
            return Err(Outcome::Malformed.into());
        }
        let frame = self
            .domain_request(
                capability(LinkLevel::L1)?,
                wire::LIST.into(),
                wire::LinkListQuery {
                    space,
                    after,
                    limit,
                },
            )
            .await?;
        let rows: Vec<rtk_links::endpoint::LinkInfo> = rtk_codec::from_slice(&frame.body)?;
        if rows.len() > usize::from(limit)
            || rows.iter().any(|row| {
                row.declaration.space != space
                    || after.is_some_and(|after| row.declaration.link <= after)
            })
            || rows
                .windows(2)
                .any(|rows| rows[0].declaration.link >= rows[1].declaration.link)
        {
            return Err(Outcome::Malformed.into());
        }
        // The local API addresses get/revoke by ID alone. Remember every validated page,
        // including a consumed join ticket whose pending redemptions can still be revoked.
        let rows = rows
            .into_iter()
            .map(|row| summary(row, &origin))
            .collect::<Result<Vec<_>>>()?;
        self.endpoint
            .run(move |ctx| {
                for row in &rows {
                    let d = &row.declaration;
                    remember_link(ctx, space, d.link, d.creator, d.level)?;
                }
                Ok(rows)
            })
            .await
    }

    /// The level of a link of `space` this endpoint knows, or is about to be told of: the
    /// capability a frame about it travels under names it.
    async fn link_level(&self, space: SpaceId, link: LinkId) -> Result<LinkLevel> {
        let known = self
            .endpoint
            .run(move |ctx| {
                if let Some(saved) = ctx.tx.get::<Saved>(RECORD, link.as_bytes())? {
                    return Ok(Some(saved.draft.level));
                }
                Ok(ctx
                    .tx
                    .get::<Declared>(DECLARED, link.as_bytes())?
                    .filter(|row| row.space == space)
                    .map(|row| row.level))
            })
            .await?;
        if let Some(level) = known {
            return Ok(level);
        }
        // A link of someone else's: each level answers only for its own links.
        for level in [LinkLevel::L1, LinkLevel::L2, LinkLevel::L3, LinkLevel::L0] {
            let found = self
                .domain_request(
                    capability(level)?,
                    wire::GET.into(),
                    wire::LinkQuery { space, link },
                )
                .await;
            if found.is_ok() {
                return Ok(level);
            }
        }
        Err(Outcome::NotFound.into())
    }

    /// Revoke future serving of a link, journal-first (§13.8). The receipt is kept, so a
    /// retry after a lost reply returns it; nothing already fetched is recalled.
    pub async fn revoke_link(&self, space: SpaceId, link: LinkId) -> Result<wire::LinkRevoked> {
        self.revoke_for(space, link, EndedBy::Revoked).await
    }

    /// End this endpoint's own link, which too many strangers redeemed to keep them out one by one.
    pub(crate) async fn end_leaked(&self, space: SpaceId, link: LinkId) -> Result<()> {
        match self.revoke_for(space, link, EndedBy::Leaked).await {
            // It ended already. Expiry and other revocations give the same answer.
            Err(error) if error.outcome() == Outcome::NotFound => {
                self.endpoint
                    .run_changed(move |ctx| {
                        announce_ended(ctx, space, link)?;
                        record_revoked(ctx, space, link)
                    })
                    .await
            }
            ended => ended.map(|_| ()),
        }
    }

    async fn revoke_for(
        &self,
        space: SpaceId,
        link: LinkId,
        cause: EndedBy,
    ) -> Result<wire::LinkRevoked> {
        let prior = self
            .endpoint
            .run(move |ctx| {
                let prior: Option<(SpaceId, wire::LinkRevoked)> =
                    ctx.tx.get(REVOCATION, link.as_bytes())?;
                if prior.as_ref().is_some_and(|(scope, _)| *scope != space) {
                    return Err(Outcome::TargetMismatch.into());
                }
                Ok(prior.map(|(_, receipt)| receipt))
            })
            .await?;
        let committed = match prior {
            Some(receipt) => receipt,
            None => {
                let level = self.link_level(space, link).await?;
                let frame = self
                    .domain_request(
                        capability(level)?,
                        wire::REVOKE.into(),
                        wire::LinkQuery { space, link },
                    )
                    .await
                    .map_err(|error| match error.outcome() {
                        Outcome::NotFound => error,
                        _ => SdkError::from(Outcome::OutcomeUnknown { reason: None }),
                    })?;
                let receipt: wire::LinkRevoked = rtk_codec::from_slice(&frame.body)
                    .map_err(|_| SdkError::from(Outcome::OutcomeUnknown { reason: None }))?;
                if receipt.position == 0 {
                    return Err(Outcome::OutcomeUnknown { reason: None }.into());
                }
                receipt
            }
        };
        let retained = committed.clone();
        self.endpoint
            .run_changed(move |ctx| {
                ctx.tx
                    .put(REVOCATION, link.as_bytes(), &(space, retained))?;
                announce_ended(ctx, space, link)?;
                record_ended(ctx, space, link, cause)
            })
            .await
            .map_err(|_| SdkError::from(Outcome::OutcomeUnknown { reason: None }))?;
        Ok(committed)
    }

    /// The live links of this endpoint, each as it was declared to the broker and the space.
    pub(crate) async fn live_links(&self) -> Result<Vec<Declaration>> {
        self.endpoint
            .run(|ctx| {
                Ok(ctx
                    .tx
                    .scan::<Saved>(RECORD, &[])?
                    .into_iter()
                    .filter(|(_, saved)| {
                        saved.committed && saved.ended.is_none() && saved.draft.expiry > ctx.now
                    })
                    // The draft lacks the ledger entry, so what is granted by it is for no link.
                    .map(|(_, saved)| match saved.creation {
                        Some(creation) => creation.statement.record.declaration().clone(),
                        None => saved.draft,
                    })
                    .collect())
            })
            .await
    }

    /// One sweep of the action-time checks of every live link this endpoint created (§13.8):
    /// serving ends, by a signed invalidation the broker journals, for a burn of an included
    /// message, a tightening by an included author, or the loss of the creator's own
    /// authority. A gap in what this endpoint knows ends nothing. Returns the links ended.
    pub async fn enforce_links(&self) -> Result<Vec<LinkId>> {
        let scope = self.successor_space;
        let route = self
            .endpoint
            .run(move |ctx| Ok(crate::succession::Route::load(ctx, scope)?.0))
            .await?;
        let candidates = self.live_links().await?;
        let mut ended = Vec::new();
        for d in candidates {
            if !route.serves(d.space) {
                continue;
            }
            let checked = {
                let d = d.clone();
                self.endpoint
                    .run(move |ctx| match serving_cause(ctx, &d) {
                        Ok(cause) => Ok(Some(cause)),
                        // What this endpoint cannot know yet is no reason to end serving.
                        Err(error) if !crate::receive::item_error(&error) => Err(error),
                        Err(_) => Ok(None),
                    })
                    .await
            };
            let cause = match checked {
                Ok(Some(Some(cause))) => cause,
                Ok(_) => continue,
                Err(error) => {
                    note!(
                        Warn,
                        log::Step::Policy,
                        "whether a link may still be served was not checked; asked again next pass",
                        space = d.space,
                        outcome = error.outcome()
                    );
                    continue;
                }
            };
            let cause = match cause {
                Cause::Burn => rtk_links::wire::InvalidationCause::Burn,
                Cause::AuthorTightening => rtk_links::wire::InvalidationCause::AuthorTightening,
                Cause::CreatorAuthorityLost => {
                    rtk_links::wire::InvalidationCause::CreatorAuthorityLost
                }
            };
            match self
                .domain_request(
                    capability(d.level)?,
                    wire::INVALIDATE.into(),
                    rtk_links::wire::InvalidateLink {
                        link: d.link,
                        space: d.space,
                        device: self.endpoint.device(),
                        cause,
                    },
                )
                .await
            {
                Ok(_) => {
                    let (space, link) = (d.space, d.link);
                    self.endpoint
                        .run_changed(move |ctx| {
                            announce_ended(ctx, space, link)?;
                            record_ended(ctx, space, link, EndedBy::Invalidated)
                        })
                        .await?;
                    ended.push(d.link);
                }
                // Already ended elsewhere (revoked, expired): nothing left to end.
                Err(error) if error.outcome() == Outcome::NotFound => {
                    let (space, link) = (d.space, d.link);
                    self.endpoint
                        .run_changed(move |ctx| {
                            record_ended(ctx, space, link, EndedBy::Invalidated)
                        })
                        .await?;
                }
                Err(error) => {
                    note!(
                        Warn,
                        log::Step::Policy,
                        "a link that has to end is still served; tried again next pass",
                        space = d.space,
                        outcome = error.outcome()
                    );
                }
            }
        }
        Ok(ended)
    }
}

fn summary(info: rtk_links::endpoint::LinkInfo, origin: &str) -> Result<LinkSummary> {
    Ok(LinkSummary {
        public_url: public_url(&info.declaration, origin)?,
        declaration: info.declaration,
        state: info.state,
        fetches: info.fetches,
        redemptions: info.redemptions,
        ip_classes: info.ip_classes,
    })
}

// The paste flow (§13.10): the content is a message in a transient note-to-self space of the
// creator, and the link is an ordinary L1 (or L2) `view` of it.
#[derive(Clone, Serialize, Deserialize)]
struct PasteState {
    space: SpaceId,
    expiry: Timestamp,
    note: Option<crate::OutboxId>,
}

pub(crate) fn paste_spaces(ctx: &Ctx<'_>) -> Result<BTreeSet<SpaceId>> {
    Ok(ctx
        .tx
        .scan::<PasteState>(PASTE, &[])?
        .into_iter()
        .map(|(_, state)| state.space)
        .collect())
}

impl Endpoint {
    /// Allocate the paste's note-to-self space once for the canonical paste `intent`.
    pub async fn prepare_paste(
        &self,
        intent: [u8; 32],
        expiry: Timestamp,
        template: rtk_policy::TemplateDocument,
    ) -> Result<SpaceId> {
        self.run_changed(move |ctx| {
            if expiry <= ctx.now || expiry.saturating_since(ctx.now) > DurationMs::from_days(30) {
                return Err(Outcome::PolicyDenied.into());
            }
            if let Some(state) = ctx.tx.get::<PasteState>(PASTE, &intent)? {
                if state.expiry != expiry {
                    return Err(Outcome::CasConflict.into());
                }
                return Ok(state.space);
            }
            let retention =
                RetentionClass::new(DurationMs::ZERO, Some(expiry.saturating_since(ctx.now)))
                    .ok_or(Outcome::Malformed)?;
            let space = crate::space_management::create_named(
                ctx,
                template,
                crate::SpaceKind::Solo,
                crate::space_management::CreationOptions {
                    name: "Paste".into(),
                    policy: None,
                    confidentiality: Confidentiality::Sealed,
                    discoverability: Discoverability::Private,
                    default_burn: None,
                    retention: Some(retention),
                    group: rtk_mls::GroupPolicy::default(),
                    witness_k: None,
                    kt_max_staleness: None,
                    verified_within: None,
                },
                true,
            )?;
            ctx.tx.put(
                PASTE,
                &intent,
                &PasteState {
                    space,
                    expiry,
                    note: None,
                },
            )?;
            Ok(space)
        })
        .await
    }

    /// The paste's note, queued once: its content is an attachment, snapshot-allowed by its own
    /// author, and burns when the link would expire.
    pub async fn queue_paste(
        &self,
        intent: [u8; 32],
        attachment: crate::PreparedAttachment,
    ) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            let mut state: PasteState = ctx.tx.get(PASTE, &intent)?.ok_or(Outcome::NotFound)?;
            if let Some(note) = state.note {
                return Ok(note);
            }
            let record = crate::space::load(ctx.tx, state.space)?;
            if record.policy.kind != crate::SpaceKind::Solo
                || record.policy.creator != ctx.principal()?
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let mut compose = Compose::new(
                state.space,
                record.main_thread,
                Payload::Text(rtk_proto::TextPayload {
                    text: String::new(),
                    supersedes: None,
                }),
            );
            compose.attachments.push(attachment);
            compose.derivative_policy.snapshot = rtk_proto::DerivativeValue::Allow;
            compose.burn = Some(rtk_proto::HeaderBurnClass {
                triggers: BurnClass::new(vec![BurnTrigger::AtTime { at: state.expiry }]),
                hide_until_floor: false,
            });
            let note = crate::outbox::queue(ctx, compose)?;
            state.note = Some(note);
            ctx.tx.put(PASTE, &intent, &state)?;
            Ok(note)
        })
        .await
    }

    /// The accepted note of a paste.
    pub async fn paste_message(&self, intent: [u8; 32]) -> Result<MessageRef> {
        self.run_changed(move |ctx| {
            let state: PasteState = ctx.tx.get(PASTE, &intent)?.ok_or(Outcome::NotFound)?;
            let outbox = crate::outbox::load(ctx.tx, state.note.ok_or(Outcome::NotFound)?)?
                .ok_or(Outcome::NotFound)?;
            let crate::outbox::EntryState::Accepted { annotation, .. } = outbox.state else {
                return Err(Outcome::JournalUnavailable.into());
            };
            let message = annotation.statement.message_ref();
            ctx.tx.put(
                PASTE_CONSENT,
                &crate::store::seq_key(message.space, message.seq),
                &(message, state.expiry),
            )?;
            Ok(message)
        })
        .await
    }

    /// The paste's note, if it was already queued by an earlier attempt of this paste.
    pub async fn paste_note(&self, intent: [u8; 32]) -> Result<Option<crate::OutboxId>> {
        self.run(move |ctx| {
            Ok(ctx
                .tx
                .get::<PasteState>(PASTE, &intent)?
                .and_then(|state| state.note))
        })
        .await
    }
}
