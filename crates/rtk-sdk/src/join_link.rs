//! Join links and guests in a space's sequenced state (PRD §13.5, §13.8, §3.5;
//! docs/notes/join-links.md).
//!
//! A join link is its creator's signed declaration, applied by every member alike as a control of
//! the space's state ([`crate::state_control`]). An Add that answers a redemption of it, and
//! nothing else, makes a guest: who came by the link, and the threads it names. Who is a guest
//! therefore follows from the declaration, the redemption and the order of the log, and every
//! member and every later newcomer judges a guest's messages alike.
//!
//! The guest role is a ceiling (§13.5): while a principal is a guest, no role, grant, authority
//! snapshot, token or further device adds to it. [`SpacePolicy::rights_at`] answers for a guest
//! from here, and leaves out `send`, because its callers ask about the whole space.
//! [`SpacePolicy::posts`] is the one question that knows the thread and the kind.
use crate::ceremony::AdmissionApproval;
use crate::endpoint::Ctx;
use crate::space::{self, SpaceKind, SpacePolicy, SpaceRecord};
use crate::state_control::{Author, Effect};
use crate::{ProjectionManifest, Result, SdkError};
use rtk_links::LinkVerb;
use rtk_links::machine::{Declaration, JoinTarget};
use rtk_links::ticket::Redemption;
use rtk_policy::Right;
use rtk_proto::{ControlPayload, Payload, Signed};
use rtk_types::{
    ConfidentialityLabel, Kind, LinkId, LinkLevel, Outcome, PrincipalId, SpaceId, ThreadId,
    Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The creator's signed declaration of a join link.
pub(crate) const CREATED_CONTROL: &str = "rtk-sdk.join-link/1";
/// A join link was revoked.
pub(crate) const ENDED_CONTROL: &str = "rtk-sdk.join-link-ended/1";

/// The most links one space keeps open, and the most of one creator. A newcomer is handed them.
const MAX_OPEN: usize = 64;
const MAX_OWN: usize = 16;
/// The most links whose end one space remembers until they would have expired anyway.
const MAX_CLOSED: usize = 1024;
/// The most threads one link names.
pub(crate) const MAX_THREADS: usize = 16;
/// The most guests one link admits.
pub const MAX_JOIN_USES: u32 = 1000;
/// What a receiver accepts of a declaration.
const LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 64 * 1024,
    max_depth: 16,
    max_seq_len: 1024,
};

/// What a space holds of its join links.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JoinLinks {
    /// The links somebody can still join through, while they have not lapsed.
    open: BTreeMap<LinkId, JoinLink>,
    /// The members that came by a link.
    guests: BTreeMap<PrincipalId, Guest>,
    /// The links that ended before they lapsed, with when they would have: none opens again.
    closed: BTreeMap<LinkId, Timestamp>,
}
/// An open join link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct JoinLink {
    /// What its creator declared: the threads, the expiry, how many it admits, and whether each
    /// redeemer is approved.
    declaration: Signed<Declaration>,
    /// The digest of the projection manifest the creator showed with it, for a link into a
    /// projection (§7.9).
    manifest: Option<[u8; 32]>,
    /// How many came by it.
    used: u32,
}
/// A member that came by a join link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guest {
    pub link: LinkId,
    /// Who created the link and admitted it, and whether they compared codes with it.
    pub creator: PrincipalId,
    pub approved: bool,
    /// The threads it may send in. It reads every thread since it joined.
    pub threads: BTreeSet<ThreadId>,
}

/// A creator's announcement of a join link to its space.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Announcement {
    declaration: Signed<Declaration>,
    /// The manifest of the projection the link opens. The creator made both, so every member can
    /// check the digest the declaration names against the document itself.
    manifest: Option<Signed<ProjectionManifest>>,
}

impl JoinLinks {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
    pub(crate) fn is_open(&self, link: LinkId) -> bool {
        self.open.contains_key(&link)
    }
    pub(crate) fn is_closed(&self, link: LinkId) -> bool {
        self.closed.contains_key(&link)
    }
    pub(crate) fn guests(&self) -> &BTreeMap<PrincipalId, Guest> {
        &self.guests
    }
    /// Close `link`, for good.
    fn close(&mut self, link: LinkId) {
        if let Some(held) = self.open.remove(&link) {
            self.closed.insert(link, held.declaration.statement.expiry);
        }
    }
}

impl SpacePolicy {
    /// How `principal` came in, while it is a guest.
    pub(crate) fn guest(&self, principal: PrincipalId) -> Option<&Guest> {
        self.join_links.guests.get(&principal)
    }
    pub(crate) fn is_guest(&self, principal: PrincipalId) -> bool {
        self.guest(principal).is_some()
    }

    /// Whether the creator of `link` may still let somebody in through it at `now`: it holds what
    /// creating the link took, and the capability it created it under was not revoked (§4.7,
    /// §13.6: no link outlives its creator's capability).
    pub(crate) fn stands(&self, link: &Declaration, now: Timestamp) -> bool {
        let revoked: BTreeSet<_> = self.all_revoked().map(|(id, _)| id).collect();
        !self.is_guest(link.creator)
            && creating_rights(link)
                .iter()
                .all(|right| self.holds_at(link.creator, right, now))
            && !link
                .creator_revocation_ids
                .iter()
                .any(|id| revoked.contains(id))
    }

    /// The links somebody can still join through at `now`.
    pub(crate) fn live_join_links(&self, now: Timestamp) -> impl Iterator<Item = &Declaration> {
        self.join_links
            .open
            .values()
            .map(|link| &link.declaration.statement)
            .filter(move |link| now < link.expiry && self.stands(link, now))
    }

    /// Whether `principal` may post a message of `kind` in `thread` at `now` (§6.15, §13.5):
    /// a member by the right its kind needs, a guest by its link.
    pub(crate) fn posts(
        &self,
        principal: PrincipalId,
        kind: &Kind,
        thread: ThreadId,
        now: Timestamp,
    ) -> bool {
        let right = space::post_right(kind);
        let Some(guest) = self.guest(principal) else {
            return right.is_none_or(|right| self.holds_at(principal, right, now));
        };
        rtk_policy::guest_may_send(&guest.threads, kind, thread)
            && right.is_none_or(|right| {
                self.permitted(principal, right)
                    && !self.rules(principal).is_some_and(|rules| rules.revoked)
            })
    }
}

/// The rights creating `link` takes, and keeping it alive (§13.8).
fn creating_rights(link: &Declaration) -> [String; 2] {
    ["invite".into(), format!("link:create:{:?}", link.level)]
}

/// The rights a guest holds in the whole space: it reads. Its `send` is [`SpacePolicy::posts`].
pub(crate) fn guest_rights() -> BTreeSet<Right> {
    space::rights(&["read"])
}

/// The controls a guest sends for itself: who it is, what it consents to, what its endpoint
/// declares, and that it leaves. Every other control makes a change, or a claim others act on,
/// that takes a right no guest holds. One this build adds later is refused until it is named here.
pub(crate) fn guest_says(payload: &Payload) -> Result<()> {
    let own = [
        crate::newcomer::REQUEST_CONTROL,
        crate::space_management::LEAVE_CONTROL,
        crate::verification::CONTROL,
        crate::departure::CONTROL,
        crate::identity_journal::IDENTITY_CONTROL,
        crate::identity_link::DEVICE_SET_CONTROL,
        crate::device_rotation::DEVICE_ROTATION_CONTROL,
        crate::trust::ORG_ROOT_CONTROL,
        crate::withdrawal::CONTROL,
        crate::consent::PUBLISHED_CONTROL,
        crate::derivation::CONSENT_CONTROL,
        crate::derivation::WIDENING_CONTROL,
        crate::derivation::RELAX_CONTROL,
        crate::consent::BOUNDARY_CONTROL,
        crate::governance::LIFT_CONTROL,
        crate::governance::NARROWING_CONTROL,
        crate::gateway_inventory::CONTROL,
        crate::egress::ACKNOWLEDGED_CONTROL,
        crate::ops::MENTION_RESULT_CONTROL,
        crate::ops::SUBSCRIPTION_CONTROL,
    ];
    match payload {
        Payload::Control(ControlPayload::Domain { name, .. }) if !own.contains(&name.as_str()) => {
            Err(Outcome::PolicyDenied.into())
        }
        Payload::Control(ControlPayload::Domain { .. }) => Ok(()),
        Payload::Control(_) => Err(Outcome::PolicyDenied.into()),
        _ => Ok(()),
    }
}

/// Whether a member may hand anything to `principal` by name. A guest's rights are its link's, so
/// a role, a grant or a snapshot that names one is void, at its author and at everybody.
pub(crate) fn require_no_guest(policy: &SpacePolicy, principal: PrincipalId) -> Result<()> {
    if policy.is_guest(principal) {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// The control that declares `link` to its space, signed by its creator, with the manifest of the
/// projection it opens.
pub(crate) fn created(
    ctx: &Ctx<'_>,
    link: &Declaration,
    manifest: Option<Signed<ProjectionManifest>>,
) -> Result<ControlPayload> {
    let declaration = Signed::sign(link.clone(), ctx.inner.keys().signing())?;
    Ok(ControlPayload::Domain {
        name: CREATED_CONTROL.into(),
        body: rtk_codec::to_vec(&Announcement {
            declaration,
            manifest,
        })?,
    })
}

pub(crate) fn manifest_digest(manifest: &Signed<ProjectionManifest>) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.sdk.projection-manifest-digest/1",
        manifest,
    )?)
}

/// The digest of the projection manifest a link opens (§7.9), if it opens a projection.
pub(crate) fn projection(link: &Declaration) -> Option<[u8; 32]> {
    match link.join_target {
        Some(JoinTarget::Projection {
            manifest_digest, ..
        }) => Some(manifest_digest),
        _ => None,
    }
}

/// The guests `link` admits in all.
pub(crate) fn uses(link: &Declaration) -> u32 {
    link.uses.unwrap_or(1)
}

/// Whether a space like this has join links like `link`. The membership of any other kind of space is
/// locked (§6.11), a template that keeps `send` from its members has nothing to give a guest, and
/// who joins where the host must stay out is compared first.
fn allowed(policy: &SpacePolicy, link: &Declaration) -> bool {
    policy.kind == SpaceKind::Group
        && policy.recovery.is_none()
        && !policy.policy.publishers_only
        && (policy.policy.min_label != ConfidentialityLabel::HostConfidential
            || link.approve_on_redeem)
}

/// Every check a join link passes, at its creator and at every member at its sequenced time. The
/// right to create it is the caller's to check. `manifest` is the digest of the manifest shown
/// with it.
pub(crate) fn check_declaration(
    space: SpaceId,
    policy: &SpacePolicy,
    link: &Declaration,
    manifest: Option<[u8; 32]>,
    now: Timestamp,
) -> Result<()> {
    let lifetime = link.expiry.checked_since(link.created_at);
    let lifetime = lifetime.ok_or(Outcome::Malformed)?;
    let target = match (&link.join_target, manifest) {
        (Some(JoinTarget::Space), None) => true,
        (
            Some(JoinTarget::Projection {
                space: target,
                manifest_digest,
                ..
            }),
            Some(shown),
        ) => *target == space && *manifest_digest == shown,
        _ => false,
    };
    let once = link.mode == rtk_links::RetrievalMode::Once;
    if link.space != space
        || !target
        || link.verb != LinkVerb::JoinGuest
        || !matches!(link.level, LinkLevel::L1 | LinkLevel::L2)
        || !(1..=MAX_JOIN_USES).contains(&uses(link))
        || (once && uses(link) != 1)
        || link.gateway.is_some()
        || link.shortener.is_some()
        || !(1..=MAX_THREADS).contains(&link.guest_threads.len())
        || link.created_at > now.saturating_add(crate::governance::CLOCK_SKEW)
        || link.expiry <= now
    {
        return Err(Outcome::Malformed.into());
    }
    rtk_types::Param::TicketLifetime.check(rtk_types::defaults::Value::Duration(lifetime))?;
    if !allowed(policy, link) {
        return Err(Outcome::PolicyDenied.into());
    }
    let links = &policy.join_links;
    if links.open.contains_key(&link.link) || links.closed.contains_key(&link.link) {
        return Err(Outcome::CasConflict.into());
    }
    let open = links
        .open
        .values()
        .map(|held| &held.declaration.statement)
        .filter(|held| now < held.expiry);
    let own = open.clone().filter(|held| held.creator == link.creator);
    let closed = links.closed.values().filter(|until| now < **until);
    // Every open link keeps a place among the closed ones, because it may end early.
    if own.count() >= MAX_OWN
        || open.clone().count() >= MAX_OPEN
        || closed.count() + open.count() >= MAX_CLOSED
    {
        return Err(Outcome::Overloaded.into());
    }
    Ok(())
}

/// Apply a sequenced declaration.
pub(crate) fn apply_created(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    author: &Author,
    bytes: &[u8],
) -> Result<Effect> {
    let shown: Announcement = rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
    let link = shown.declaration.statement.clone();
    author.made(&shown.declaration, link.creator, link.device)?;
    let manifest = match &shown.manifest {
        None => None,
        Some(manifest) => {
            author.made(manifest, link.creator, manifest.statement.projector)?;
            let selection = &manifest.statement.selection;
            if selection.destination != space || !selection.projection {
                return Err(Outcome::TargetMismatch.into());
            }
            Some(manifest_digest(manifest)?)
        }
    };
    let mut record = space::load(ctx.tx, space)?;
    check_declaration(space, &record.policy, &link, manifest, ctx.now)?;
    for right in creating_rights(&link) {
        if !crate::authority::may(ctx, &record, author.principal, &Right::new(right)?)? {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    if !record.policy.stands(&link, ctx.now) {
        return Err(Outcome::PolicyDenied.into());
    }
    drop_lapsed(&mut record.policy, ctx.now);
    let held = JoinLink {
        declaration: shown.declaration,
        manifest,
        used: 0,
    };
    record.policy.join_links.open.insert(link.link, held);
    changed(ctx, &record)?;
    crate::links::note_declared(ctx, &link)?;
    Ok(Effect::Added)
}

/// Apply a sequenced revocation of a join link: by its creator, a holder of its level's right, or
/// an administrator (§13.8). Nobody joins through it any more. A guest that did stays a guest.
pub(crate) fn apply_ended(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    author: &Author,
    bytes: &[u8],
) -> Result<()> {
    let link: LinkId = rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
    let mut record = space::load(ctx.tx, space)?;
    let Some(held) = record.policy.join_links.open.get(&link) else {
        return Ok(());
    };
    let declaration = &held.declaration.statement;
    let mut may = author.principal == declaration.creator;
    for right in [
        "space:admin",
        &format!("link:create:{:?}", declaration.level),
    ] {
        may |= crate::authority::may(ctx, &record, author.principal, &Right::new(right)?)?;
    }
    if !may {
        return Err(Outcome::PolicyDenied.into());
    }
    record.policy.join_links.close(link);
    changed(ctx, &record)?;
    crate::links::record_revoked(ctx, space, link)
}

/// Store a change of the space's join links. The label reads them (§3.5).
fn changed(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<()> {
    space::store(ctx.tx, record)?;
    ctx.tx
        .delete(crate::store::LABEL_INPUT_CACHE, record.space.as_bytes())
}

/// The principal of `redemption` joined through its link (the Add was checked): it is a guest from
/// here on, and the link admits one fewer.
pub(crate) fn arrived(policy: &mut SpacePolicy, redemption: &Redemption) {
    let links = &mut policy.join_links;
    let Some(held) = links.open.get_mut(&redemption.link) else {
        return;
    };
    held.used = held.used.saturating_add(1);
    let link = &held.declaration.statement;
    let guest = Guest {
        link: link.link,
        creator: link.creator,
        approved: link.approve_on_redeem,
        threads: link.guest_threads.clone(),
    };
    if held.used >= uses(link) {
        links.close(redemption.link);
    }
    links.guests.insert(redemption.principal, guest);
}

/// Forget what lapsed by the sequenced time `at`.
pub(crate) fn drop_lapsed(policy: &mut SpacePolicy, at: Timestamp) {
    let links = &mut policy.join_links;
    links
        .open
        .retain(|_, link| at < link.declaration.statement.expiry);
    links.closed.retain(|_, until| at < *until);
}

/// `principal` left: it is no guest any more, and the links it created admit nobody.
pub(crate) fn departed(policy: &mut SpacePolicy, principal: PrincipalId) {
    let links = &mut policy.join_links;
    links.guests.remove(&principal);
    let own: Vec<_> = links
        .open
        .iter()
        .filter(|(_, link)| link.declaration.statement.creator == principal)
        .map(|(id, _)| *id)
        .collect();
    for link in own {
        links.close(link);
    }
}

/// A sequenced change of what members may do, applied at `at`, left some links without what
/// [`SpacePolicy::stands`] asks, or the space without what lets a link be. They end for good:
/// what gives the right back later gives back no link (§13.6, §13.8).
pub(crate) fn close_fallen(ctx: &Ctx<'_>, space: SpaceId, at: Timestamp) -> Result<()> {
    let mut record = space::load(ctx.tx, space)?;
    let policy = &record.policy;
    let fallen: Vec<_> = policy
        .join_links
        .open
        .iter()
        .map(|(id, held)| (*id, &held.declaration.statement))
        .filter(|(_, link)| !policy.stands(link, at) || !allowed(policy, link))
        .map(|(id, _)| id)
        .collect();
    crate::links::mark_fallen(ctx, space, policy, &fallen, at)?;
    if fallen.is_empty() {
        return Ok(());
    }
    for link in &fallen {
        record.policy.join_links.close(*link);
    }
    changed(ctx, &record)
}

/// The links and guests in a handed policy. Every open link is checked against its creator's
/// signature, so that no committer can hand a newcomer one that was never declared. That a guest
/// is one, and that nothing is missing, only the log shows: a second holder confirms it, as it
/// does the table of members.
pub(crate) fn verify_held(ctx: &Ctx<'_>, space: SpaceId, policy: &SpacePolicy) -> Result<()> {
    let links = &policy.join_links;
    let sound = links.open.len() <= MAX_OPEN
        && links.closed.len() <= MAX_CLOSED
        && links.open.iter().all(|(id, held)| {
            let link = &held.declaration.statement;
            link.link == *id
                && link.space == space
                && link.verb == LinkVerb::JoinGuest
                && link.guest_threads.len() <= MAX_THREADS
                && held.used < uses(link)
                && !links.closed.contains_key(id)
        })
        && links.guests.iter().all(|(principal, guest)| {
            policy.rights.contains_key(principal) && guest.threads.len() <= MAX_THREADS
        });
    if !sound {
        return Err(Outcome::HeaderMismatch.into());
    }
    for held in links.open.values() {
        let creator = held.declaration.statement.creator;
        if !crate::governance::signed_by(ctx, creator, |key| {
            Ok(held.declaration.verify(key).map(|_| ())?)
        })? {
            return Err(Outcome::HeaderMismatch.into());
        }
    }
    Ok(())
}

/// The principals whose signatures a handed state's links carry.
pub(crate) fn signers(policy: &SpacePolicy) -> impl Iterator<Item = PrincipalId> {
    policy
        .join_links
        .open
        .values()
        .map(|link| link.declaration.statement.creator)
}

/// The members of `roster` whose word can settle what a newcomer holds, or halt the space. A
/// guest's cannot: a link without approval lets anybody in who found its URL.
pub(crate) fn holders(
    policy: &SpacePolicy,
    roster: &[rtk_proto::DeviceCertificate],
) -> Vec<rtk_proto::DeviceCertificate> {
    roster
        .iter()
        .filter(|member| !policy.is_guest(member.principal))
        .cloned()
        .collect()
}

/// What the space's label reads of its join links (§3.5, input 1).
pub(crate) fn label_paths(
    policy: &SpacePolicy,
    now: Timestamp,
) -> Vec<rtk_labels::labels::JoinPath> {
    policy
        .live_join_links(now)
        .map(|link| rtk_labels::labels::JoinPath {
            approve_on_redeem: link.approve_on_redeem,
            expires_at: link.expiry,
        })
        .collect()
}

/// Whether `principal` may remove the guest `guest` without administering the space (§13.8): it
/// created the link the guest came by. One that has itself become a guest since may not.
pub(crate) fn may_remove(policy: &SpacePolicy, principal: PrincipalId, guest: PrincipalId) -> bool {
    !policy.is_guest(principal)
        && policy
            .guest(guest)
            .is_some_and(|guest| guest.creator == principal)
}

/// The admission rule for a device that came by a link, for its creator before it commits and for
/// every member at `at`, the time the Add was sequenced (§13.8). `request` and `policy` are the
/// ones of checks (a)–(f), which run here too.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check(
    ctx: &Ctx<'_>,
    committer: &rtk_identity::DeviceSet,
    policy: &SpacePolicy,
    signed: &Signed<Redemption>,
    approval: Option<&AdmissionApproval>,
    request: &rtk_identity::AdmissionRequest,
    admission_policy: &rtk_identity::EndpointAdmissionPolicy,
    at: Timestamp,
) -> Result<rtk_links::ticket::TicketGrant> {
    let redemption = &signed.statement;
    let refused = || SdkError::Outcome(Outcome::NotAdmitted);
    let held = policy
        .join_links
        .open
        .get(&redemption.link)
        .ok_or_else(refused)?;
    let link = &held.declaration.statement;
    // A member does not become a guest, and a guest does not change its link.
    if policy.rights.contains_key(&redemption.principal) || !policy.stands(link, at) {
        return Err(refused());
    }
    let context = redemption.context(link);
    let ceremony = approval
        .map(|approval| approval.verify_sequenced(ctx, committer, &context, at))
        .transpose()?;
    rtk_links::ticket::approve_join(
        link,
        signed,
        request,
        admission_policy,
        ceremony.as_ref(),
        held.manifest,
        at,
    )
    .map_err(|_| refused())
}
