//! What this endpoint hands its principal's custodian so that it can judge a use itself
//! (PRD §7.11 "Using a secret" steps 3 and 4): the grants and stops of a space, signed by whoever
//! may publish its policy, and the journal's receipt for an attempt.
//!
//! The space's sequencer holds only a signed digest of the grants ([`GrantAnchor`]). A publisher
//! sends what it stands for to the members as a sealed control, because nobody can work out later
//! what held at an earlier position. Each device keeps those it received and shows its custodian
//! the one the sequencer's signed page names.
use crate::SpacePolicy;
use crate::endpoint::Ctx;
use crate::space::SpaceRecord;
use crate::{Endpoint, Result, SdkError};
use rtk_broker::SpacePolicy as BrokerPolicy;
use rtk_proto::custody::{
    ApprovalNeed, AttemptProof, Behind, EffectOpening, GrantAnchor, Openings, Shift, UseGrants,
};
use rtk_proto::{Payload, Signed, UseEffect, UseRequest};
use rtk_types::{DeviceId, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// The opening of a published anchor, for every member.
pub(crate) const CONTROL: &str = "rtk-sdk.custody-grants/1";
/// The openings this device holds, by space and digest.
const GRANTS: &str = "custody-grants";
/// The spaces in which a member was given a secret. Only those need grants for a custodian, and
/// each publication raises the policy's generation for everybody.
const WANTED: &str = "custody-grants-wanted";
/// The last [`ServerPage`] of a space that may move, by space.
const PAGE: &str = "custody-server-page";
/// The controls the sequencer lists beside the latest anchor, by space.
const LISTED: &str = "custody-listed-controls";
/// The sequencer lists a bounded number of them. New grants well before that keep the list short.
const RENEW_AFTER: usize = 64;

/// How long [`crate::BrokerClient::keep_grants`] lets several changes come together, and when it
/// looks without one.
const SETTLE: Duration = Duration::from_millis(100);
const LOOK_AGAIN: Duration = Duration::from_secs(60);

/// The positions of the controls that take something away, and of the latest that changes who may.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Listed {
    controls: BTreeSet<Seq>,
    authority: Option<Seq>,
}

fn grants_key(space: SpaceId, digest: &[u8; 32]) -> Vec<u8> {
    [space.as_bytes().as_slice(), digest.as_slice()].concat()
}

/// A member was given a secret in `space`, or a custodian holds one of it.
pub(crate) fn wanted(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if ctx.tx.exists(WANTED, space.as_bytes())? {
        return Ok(());
    }
    ctx.tx.put(WANTED, space.as_bytes(), &space)
}

/// The control `payload` at `seq` takes something away, so the sequencer lists it. Grants signed
/// before a change of authority are out of date, even if they turn out the same.
pub(crate) fn listed(ctx: &Ctx<'_>, space: SpaceId, seq: Seq, payload: &Payload) -> Result<()> {
    if !crate::state_control::takes_away(payload) {
        return Ok(());
    }
    let mut listed: Listed = ctx.tx.get(LISTED, space.as_bytes())?.unwrap_or_default();
    listed.controls.insert(seq);
    // The newest are enough to tell when there are too many.
    if listed.controls.len() > RENEW_AFTER {
        listed.controls.pop_first();
    }
    if let Payload::Control(rtk_proto::ControlPayload::Domain { name, .. }) = payload
        && crate::state_control::changes_authority(name)
    {
        listed.authority = listed.authority.max(Some(seq));
    }
    ctx.tx.put(LISTED, space.as_bytes(), &listed)
}

/// Keep what a publisher says its anchor stands for. The custodian compares it with the digest.
pub(crate) fn received(ctx: &Ctx<'_>, space: SpaceId, body: &[u8]) -> Result<()> {
    let grants: UseGrants = rtk_codec::from_slice(body)?;
    wanted(ctx, space)?;
    ctx.tx
        .put(GRANTS, &grants_key(space, &grants.digest()?), &grants)
}

/// Who holds what the custodian asks about, and what is stopped, after everything this device
/// applied of the space.
fn grants(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<UseGrants> {
    let policy = &record.policy;
    let now = ctx.now;
    let holders = |right: &str| -> BTreeMap<PrincipalId, Option<Timestamp>> {
        policy
            .rights
            .keys()
            .filter(|principal| policy.holds_at(**principal, right, now))
            .map(|principal| (*principal, policy.runs_out(*principal, &[right], now)))
            .collect()
    };
    let mut editors: BTreeMap<_, _> = policy
        .rights
        .keys()
        .filter(|principal| {
            EDITING
                .iter()
                .any(|right| policy.holds_at(**principal, right, now))
        })
        .map(|principal| (*principal, policy.runs_out(*principal, &EDITING, now)))
        .collect();
    editors.insert(policy.creator, None);
    let mut rests_on: BTreeMap<PrincipalId, BTreeSet<Behind>> = BTreeMap::new();
    for principal in policy.rights.keys() {
        for issuance in policy.live_issuances(*principal, now) {
            let needed = issuance.grants.iter().any(|grant| {
                HELD.iter().any(|right| {
                    rtk_policy::Right::new(*right).is_ok_and(|asked| grant.right.covers(&asked))
                        && !policy.exercises(*principal, right, now)
                })
            });
            if needed {
                rests_on.entry(*principal).or_default().insert(Behind {
                    issuer: issuance.issuer,
                    device: (!crate::capability::under_space(policy, issuance))
                        .then_some(issuance.device),
                });
            }
        }
    }
    let changed = seen(ctx, record)?;
    Ok(UseGrants {
        generation: policy.generation,
        users: holders("secret:use"),
        sharers: holders("secret:share"),
        approvers: holders("approval:sign"),
        operators: holders("andon"),
        approvals_on_e3: policy.policy.approvals_on_e3,
        threshold: policy.approval_threshold.max(1),
        stops: crate::andon::held(ctx.tx, record.space)?,
        devices: crate::space::roster(ctx, record.space)?
            .into_iter()
            .map(|member| member.device)
            .collect(),
        editors,
        rests_on,
        changed,
        policy_signature: record.policy_statement.signature,
        succession: successors(record)?,
        administrators: if policy
            .succession
            .as_ref()
            .is_some_and(|plan| plan.group.is_some())
        {
            holders("space:admin")
        } else {
            BTreeMap::new()
        },
    })
}

/// Who may appoint the successor of the space's server, by the space's own policy (§18.4).
fn successors(record: &SpaceRecord) -> Result<Option<[u8; 32]>> {
    record
        .policy
        .succession
        .as_ref()
        .map(|plan| plan.custody_commitment(&crate::space::admission_lock(&record.group)))
        .transpose()
        .map_err(|error| rtk_types::HasOutcome::outcome(&error).into())
}

/// The last control that changes who may do what which this device knows of in `space`: one it read, or
/// one that the state it was handed took in.
fn seen(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<Seq> {
    let listed: Option<Listed> = ctx.tx.get(LISTED, record.space.as_bytes())?;
    let read = listed.and_then(|listed| listed.authority);
    Ok(read.max(record.policy.changes.latest()).unwrap_or(Seq(0)))
}

/// Where the latest changes of who may do what stand in a space, and whose they are. Everybody's state
/// holds the same, so the members agree on what the sender of the next one cannot have known.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuthorityChanges {
    /// The latest of all, and the latest that another device than that one's made.
    all: Vec<(Seq, DeviceId)>,
    /// The same of those that gave somebody something.
    gave: Vec<(Seq, DeviceId)>,
}
impl AuthorityChanges {
    pub(crate) fn is_empty(&self) -> bool {
        self.all.is_empty()
    }
    fn latest(&self) -> Option<Seq> {
        self.all.first().map(|(seq, _)| *seq)
    }
    fn add(&mut self, seq: Seq, by: DeviceId, gave: bool) {
        for list in std::iter::once(&mut self.all).chain(gave.then_some(&mut self.gave)) {
            list.retain(|(_, device)| *device != by);
            list.insert(0, (seq, by));
            list.truncate(2);
        }
    }
    /// Whether `list` has one after `seen` that `by` did not make itself.
    fn unknown(list: &[(Seq, DeviceId)], seen: Seq, by: DeviceId) -> bool {
        list.iter()
            .any(|(seq, device)| *seq > seen && *device != by)
    }
}

/// Compare what the change `name` by `by` at `seq` says it takes away with what it does here, before it
/// applies. A custodian believes the first until there are new grants, so a change that hides
/// something counts for nobody. One that names more only makes somebody wait. The result is to be
/// [`note`]d once the change has applied.
pub(crate) fn check(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (name, body): (&str, &[u8]),
    says: Option<&Shift>,
    (seq, by): (Seq, DeviceId),
) -> Result<bool> {
    // Until there are new grants, a custodian admits nobody after one that says nothing.
    let Some(says) = says else {
        return Ok(true);
    };
    let policy = crate::space::load(ctx.tx, space)?.policy;
    let does = match crate::receive::verdict(effect_of(&[&policy], name, body, ctx.now))? {
        Ok(Some(does)) => does,
        // It names what this state does not have, or is refused for itself.
        Ok(None) | Err(_) => return Ok(says.gives),
    };
    let told = &policy.changes;
    // The custodian counts what somebody gave in the meantime as unknown.
    let loses =
        does.loses.is_subset(&says.loses) || AuthorityChanges::unknown(&told.gave, says.seen, by);
    let approvals = does.approvals.is_none_or(|needs| {
        says.approvals.is_some_and(|said| {
            (said.on_e3 || !needs.on_e3)
                && said.threshold >= needs.threshold
                && (said.generation >= needs.generation
                    || AuthorityChanges::unknown(&told.all, says.seen, by))
        })
    });
    if loses && approvals && (says.gives || !does.gives) {
        return Ok(says.gives);
    }
    if crate::missed::uncertain_size(ctx.tx, space, seq)? {
        // What this device lacks may be why it sees it otherwise.
        ctx.unjudged.set(true);
    }
    rtk_env::log::note!(
        Refused,
        rtk_env::log::Step::Control,
        "a change of rights does more than it tells the custodians; it counts for nobody",
        space,
        seq,
        loses,
        approvals,
        gives = says.gives || !does.gives
    );
    Err(Outcome::HeaderMismatch.into())
}

/// The change at `seq` by `by` applied, and `gave` somebody something or not.
pub(crate) fn note(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (seq, by): (Seq, DeviceId),
    gave: bool,
) -> Result<()> {
    let mut record = crate::space::load(ctx.tx, space)?;
    record.policy.changes.add(seq, by, gave);
    crate::space::store(ctx.tx, &record)
}

/// The rights a custodian asks about.
const HELD: [&str; 4] = ["secret:use", "secret:share", "approval:sign", "andon"];
/// Those that let somebody take another's away.
const EDITING: [&str; 4] = ["space:admin", "role:create", "role:edit", "grant:issue"];
fn asked() -> impl Iterator<Item = &'static str> {
    HELD.into_iter().chain(EDITING)
}

/// Put what the change of authority `payload` does to the rights a custodian asks about in front of
/// its body, for the custodians of the space (§7.11). They cannot work it out: they hold neither the
/// roles nor the policy. `waiting` is the entry of the outbox that holds it, once one does. Returns
/// whether that changed the payload.
pub(crate) fn tell(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    waiting: Option<crate::OutboxId>,
    payload: &mut Payload,
) -> Result<bool> {
    let Some((name, body)) = crate::state_control::of(payload)
        .filter(|(name, _)| crate::state_control::changes_authority(name))
    else {
        return Ok(false);
    };
    let told = match shift(ctx, record, waiting, name, body)? {
        Some(shift) => shift.wrap(body)?,
        // Without it a custodian waits for new grants.
        None => body.to_vec(),
    };
    let Payload::Control(rtk_proto::ControlPayload::Domain { body, .. }) = payload else {
        return Ok(false);
    };
    let changed = *body != told;
    *body = told;
    Ok(changed)
}

/// What the change `name` does. Everybody whose right hangs on what it takes counts as losing it, even
/// where another role still confers the same: somebody else may be taking that one at this moment.
/// None where this device cannot tell whom it concerns.
fn shift(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    waiting: Option<crate::OutboxId>,
    name: &str,
    body: &[u8],
) -> Result<Option<Shift>> {
    // This device's own earlier changes may be on their way still, and may yet be refused.
    let mut ahead = record.policy.clone();
    for change in crate::outbox::open_changes(ctx.tx, record.space, waiting)? {
        if let Some((name, body)) = crate::state_control::of(&change) {
            crate::governance::anticipate(&mut ahead, name, body)?;
        }
    }
    let does = effect_of(&[&record.policy, &ahead], name, body, ctx.now)?;
    Ok(match does {
        Some(does) => Some(Shift {
            seen: seen(ctx, record)?,
            ..does
        }),
        None => None,
    })
}

/// What the change `name` does to each of `policies`, all together, at `now`.
fn effect_of(
    policies: &[&SpacePolicy],
    name: &str,
    body: &[u8],
    now: Timestamp,
) -> Result<Option<Shift>> {
    use crate::governance::{Conferral, GrantIssuance, RoleEdit, RoleMutation};
    let mut shift = Shift::default();
    let concerns = |rights: &BTreeSet<rtk_policy::Right>| {
        asked().any(|right| crate::governance::covers(rights, right))
    };
    for policy in policies.iter().copied() {
        let mut ends_grants = false;
        match name {
            crate::governance::ROLE_CONTROL => {
                let edit = rtk_codec::from_slice::<Conferral<RoleEdit>>(body)?
                    .statement
                    .statement;
                ends_grants = edit.mutation == RoleMutation::ReplaceAuthority;
                let mut after = policy.clone();
                crate::governance::anticipate(&mut after, name, body)?;
                let old = policy.conferred_by(&edit.role, now);
                let new = after.conferred_by(&edit.role, now);
                let held = policy.roles.get(&edit.role).map(|signed| &signed.statement);
                let ends =
                    |edit: &RoleEdit| edit.expires.unwrap_or(Timestamp::from_millis(u64::MAX));
                let sooner = held.is_some_and(|held| ends(&edit) < ends(held));
                let taken: BTreeSet<_> = old
                    .iter()
                    .filter(|right| sooner || !new.iter().any(|new| new.covers(right)))
                    .cloned()
                    .collect();
                let narrowed = concerns(&taken);
                let conferred = concerns(&old);
                // A holder may come in before the change arrives.
                let holders = policy
                    .roles
                    .values()
                    .flat_map(|role| &role.statement.holders);
                shift
                    .loses
                    .extend(policy.rights.keys().chain(holders).filter(|principal| {
                        let dropped = conferred
                            && held.is_some_and(|held| held.holders.contains(principal))
                            && !edit.holders.contains(principal);
                        dropped
                            || narrowed
                                && policy
                                    .roles_of(**principal, Some(now))
                                    .any(|role| role.role == edit.role)
                    }));
                shift.gives |= concerns(&new)
                    && held.is_none_or(|held| {
                        !edit.holders.is_subset(&held.holders)
                            || !new.is_subset(&old)
                            || ends(&edit) > ends(held)
                    });
            }
            crate::governance::GRANT_CONTROL => {
                rtk_codec::from_slice::<Conferral<GrantIssuance>>(body)?;
                shift.gives = true;
            }
            crate::governance::GRANT_REVOKE_CONTROL => {
                let mut after = policy.clone();
                crate::governance::anticipate(&mut after, name, body)?;
                let ended: BTreeSet<_> = policy
                    .grants
                    .iter()
                    .filter(|grant| !after.grants.contains(grant))
                    .filter_map(|grant| grant.statement.grantee())
                    .collect();
                if ended.is_empty() {
                    return Ok(None);
                }
                shift.loses.extend(ended);
            }
            crate::authority::CONTROL | crate::space_management::CONTROL => {
                let after = if name == crate::authority::CONTROL {
                    let mut after = policy.clone();
                    crate::governance::anticipate(&mut after, name, body)?;
                    after.generation = rtk_types::Generation(policy.generation.0.saturating_add(1));
                    after
                } else {
                    crate::space_management::after(policy, body)?
                };
                shift.approvals = Some(ApprovalNeed {
                    generation: after.generation,
                    on_e3: after.policy.approvals_on_e3,
                    threshold: after.approval_threshold.max(1),
                });
                // Without roles and grants, which these change nothing of.
                let bare = |policy: &SpacePolicy| {
                    let mut bare = policy.clone();
                    bare.roles.clear();
                    bare.grants.clear();
                    bare
                };
                let (was, is) = (bare(policy), bare(&after));
                for principal in policy.rights.keys() {
                    for right in asked() {
                        let of = |policy: &SpacePolicy| {
                            (
                                policy.holds_at(*principal, right, now),
                                policy.permitted(*principal, right),
                            )
                        };
                        let ((held, free), (holds, frees)) = (of(&was), of(&is));
                        if held && !holds || free && !frees {
                            shift.loses.insert(*principal);
                        }
                        shift.gives |= holds && !held || frees && !free;
                    }
                }
            }
            _ => return Ok(None),
        }
        // A grant ends with its issuer's right to what it grants.
        let granted: Vec<_> = policy
            .grants
            .iter()
            .map(|grant| &grant.statement)
            .filter(|grant| ends_grants || shift.loses.contains(&grant.issuer))
            .filter_map(GrantIssuance::grantee)
            .collect();
        shift.loses.extend(granted);
    }
    Ok(Some(shift))
}

/// The grants to sign anew where those in `policy` no longer say what holds, and their digest. Only
/// a publisher of the policy signs any, and only where somebody has a secret.
fn due(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    policy: &BrokerPolicy,
) -> Result<Option<(UseGrants, [u8; 32])>> {
    use rtk_broker::policy::{holds, rights};
    let mine = policy.rights_at(ctx.principal()?, ctx.now);
    if !record.is_operational()
        // A space that may move signs them while its server can still say that they are its own.
        || policy.custody.is_none()
            && policy.succession.is_none()
            && !ctx.tx.exists(WANTED, record.space.as_bytes())?
        || !(holds(&mine, rights::ADMIN) || holds(&mine, rights::ROLE_EDIT))
    {
        return Ok(None);
    }
    let grants = grants(ctx, record)?;
    let digest = grants.digest()?;
    if let Some(held) = policy.custody.as_ref().map(|held| &held.statement) {
        let listed: Listed = ctx
            .tx
            .get(LISTED, record.space.as_bytes())?
            .unwrap_or_default();
        let since = |seq: &Seq| *seq > held.through;
        let changed = listed.authority.as_ref().is_some_and(since);
        let full = listed.controls.iter().filter(|seq| since(seq)).count() >= RENEW_AFTER;
        // Another publisher may be ahead of this device: its grants take in more.
        if record.cursor < held.through || held.grants == digest && !changed && !full {
            return Ok(None);
        }
    }
    Ok(Some((grants, digest)))
}

/// Sign the grants anew in `policy`, which is about to be published, if they are [`due`].
pub(crate) fn anchor(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    policy: &mut BrokerPolicy,
) -> Result<()> {
    let Some((grants, digest)) = due(ctx, record, policy)? else {
        return Ok(());
    };
    wanted(ctx, record.space)?;
    policy.custody = Some(Signed::sign(
        GrantAnchor {
            space: record.space,
            through: record.cursor,
            grants: digest,
            issuer: ctx.inner.device,
        },
        ctx.inner.keys().signing(),
    )?);
    let key = grants_key(record.space, &digest);
    if ctx.tx.exists(GRANTS, &key)? {
        return Ok(());
    }
    let body = rtk_codec::to_vec(&grants)?;
    ctx.tx.put(GRANTS, &key, &grants)?;
    crate::outbox::queue(
        ctx,
        crate::Compose::new(
            record.space,
            record.main_thread,
            Payload::Control(rtk_proto::ControlPayload::Domain {
                name: CONTROL.into(),
                body,
            }),
        ),
    )?;
    Ok(())
}

/// What the custodian needs beside the sequencer's signed page: the grants it names and what the
/// controls it lists say. [`Unknown`] is a complete page whose grants this device does not know, because no publisher signed any yet or what they stand for is still on its way.
pub(crate) fn openings(
    ctx: &Ctx<'_>,
    space: SpaceId,
    snapshot: &[u8],
) -> Result<std::result::Result<Option<Box<Openings>>, Unknown>> {
    let page: Signed<rtk_proto::endpoint_feeds::FeedSnapshot> = rtk_codec::from_slice(snapshot)?;
    wanted(ctx, space)?;
    if page.statement.feeds.is_none() {
        // The custodian asks for the rest first.
        return Ok(Ok(None));
    }
    let Some(head) = &page.statement.custody else {
        return Ok(Err(Unknown));
    };
    let named = grants_key(space, &head.anchor.statement.grants);
    let Some(grants) = ctx.tx.get::<UseGrants>(GRANTS, &named)? else {
        return Ok(Err(Unknown));
    };
    let mut controls = BTreeMap::new();
    for mark in &head.controls {
        if let Some(body) = crate::receive::message_body(ctx.tx, space, mark.seq)?
            && let Some(padded) = crate::receive::as_sent(&mark.header.statement, &body)
        {
            controls.insert(mark.seq, serde_bytes::ByteBuf::from(padded.to_vec()));
        } else if mark.seq > head.anchor.statement.through {
            // It may be a stop that this device has yet to read.
            return Ok(Err(Unknown));
        }
        // An older one may be from before this device came in, or deleted. The custodian judges that.
    }
    if grants.succession.is_some() {
        let page = ServerPage {
            page: snapshot.to_vec(),
            grants: grants.clone(),
        };
        ctx.tx.put(PAGE, space.as_bytes(), &page)?;
    }
    Ok(Ok(Some(Box::new(Openings { grants, controls }))))
}
/// What the space's server last signed of who is in it, with the grants named there. A custodian
/// that is told of a successor later reads from it who could appoint one ([`moves`]).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct ServerPage {
    #[serde(with = "serde_bytes")]
    page: Vec<u8>,
    grants: UseGrants,
}

impl ServerPage {
    /// The page under the last key of the former server. If it was lost right after it changed that
    /// key, this device holds one under the key before, and the proposal shows the other.
    fn signed_last(&self, proposal: &rtk_broker::succession::Proposal) -> Vec<u8> {
        let read = |bytes: &[u8]| {
            let key = proposal.previous_changes()?.last()?;
            let page: Signed<rtk_proto::endpoint_feeds::FeedSnapshot> =
                rtk_codec::from_slice(bytes).ok()?;
            page.verify(&key).ok()?.custody.clone()
        };
        let same_grants = |head: rtk_proto::custody::CustodyHead| {
            self.grants
                .digest()
                .is_ok_and(|grants| head.anchor.statement.grants == grants)
        };
        if read(&self.page).is_none() && read(&proposal.custody_page).is_some_and(same_grants) {
            return proposal.custody_page.clone();
        }
        self.page.clone()
    }

    pub(crate) fn shown(
        self,
        proposal: rtk_broker::succession::Proposal,
        policy: rtk_broker::SpacePolicy,
        decision: rtk_broker::succession::Appointment,
        installed: Signed<rtk_broker::succession::Installed>,
        opening: Option<[u8; 32]>,
    ) -> rtk_custodian::follow::Moved {
        rtk_custodian::follow::Moved {
            page: self.signed_last(&proposal),
            grants: self.grants,
            proposal,
            policy,
            decision,
            installed,
            opening,
        }
    }
}

/// The page that proves a move away from `space`'s present server, which stands from then on.
pub(crate) fn take_page(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<ServerPage>> {
    let page = ctx.tx.get(PAGE, space.as_bytes())?;
    ctx.tx.delete(PAGE, space.as_bytes())?;
    Ok(page)
}

/// That page, while the former server's word is still kept.
pub(crate) fn server_page(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<Option<ServerPage>> {
    tx.get(PAGE, space.as_bytes())
}

/// Whether the page kept for a move predates the current server key, grants or members.
fn page_due(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<bool> {
    let Some(record) = crate::space::find(ctx.tx, space)? else {
        return Ok(false);
    };
    let policy: Option<BrokerPolicy> = ctx.tx.get(crate::join::BROKER_POLICY, space.as_bytes())?;
    let Some(policy) = policy.filter(|policy| policy.succession.is_some()) else {
        return Ok(false);
    };
    let Some(signed) = policy.custody.filter(|_| record.is_operational()) else {
        return Ok(false);
    };
    let Some(held) = ctx.tx.get::<ServerPage>(PAGE, space.as_bytes())? else {
        return Ok(true);
    };
    let page: Signed<rtk_proto::endpoint_feeds::FeedSnapshot> = rtk_codec::from_slice(&held.page)?;
    // A server can rotate its key without a change to the space. The custodian will
    // check the appointment against a page signed by the new key.
    let Ok(page) = page.verify(&crate::sequencer::key(ctx, space)?) else {
        return Ok(true);
    };
    let members: BTreeSet<_> = crate::space::roster(ctx, space)?
        .into_iter()
        .map(|member| crate::chain::slot(ctx.tx, space, member.principal, member.device))
        .collect::<Result<_>>()?;
    Ok(page
        .custody
        .as_ref()
        .is_none_or(|head| head.anchor != signed || !head.members.keys().eq(members.iter())))
}

/// The spaces with work, and a word in the log where they could not be read.
fn readable<T: Default>(found: Result<T>) -> T {
    found.unwrap_or_else(|error| {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Worker,
            "which spaces need their grants or pages kept could not be read",
            outcome = rtk_types::HasOutcome::outcome(&error)
        );
        T::default()
    })
}

/// A page names grants or a control that this device cannot show.
pub(crate) struct Unknown;

impl crate::BrokerClient {
    /// [`Endpoint::attempt_proof`] as a custodian takes it. Where the space's server replaced its
    /// key since it signed the receipt, or the space moved, the server is asked for the same one
    /// again: a custodian can't tell an old signature from one that whoever holds the replaced key
    /// makes today (§7.6). The journal knows the attempt and enters nothing twice.
    pub async fn attempt_proof(&self, request: &UseRequest) -> Result<Option<Box<AttemptProof>>> {
        let Some(mut proof) = self.endpoint.attempt_proof(request).await? else {
            return Ok(None);
        };
        let (space, committed) = (proof.space, proof.committed()?);
        let replaced = self
            .endpoint
            .run(move |ctx| {
                let present = crate::sequencer::key(ctx, space)?;
                Ok(committed.verify(&present).is_err())
            })
            .await?;
        if replaced {
            let event = rtk_proto::EvidenceEvent::Attempt(Box::new(proof.event.clone()));
            let ack = self.append_evidence(space, event).await?;
            proof.position = ack.position;
            proof.commit = ack.commit.ok_or(Outcome::JournalUnavailable)?;
        }
        Ok(Some(proof))
    }

    /// Keep the signed grants of the spaces this device publishes the policy of in step with what
    /// it applied: a member's custodian admits no use after a change of rights until it has them.
    pub(crate) async fn keep_grants(&self) {
        let mut status = self.status();
        let mut changes = self.endpoint.changes();
        let mut aligned = tokio::time::Instant::now();
        loop {
            if status
                .wait_for(crate::client::ClientStatus::in_session)
                .await
                .is_err()
            {
                return;
            }
            changes.borrow_and_update();
            // Whoever changed a right tells the sequencer at once. This is for a change whose device
            // stopped before that, or could not.
            if aligned.elapsed() >= LOOK_AGAIN {
                self.align_rights().await;
                aligned = tokio::time::Instant::now();
            }
            for space in readable(self.grants_due().await) {
                if let Err(error) = self.endpoint.align_broker_rights(self, space).await {
                    rtk_env::log::note!(
                        Debug,
                        rtk_env::log::Step::Worker,
                        "grants not published yet",
                        space,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                }
            }
            for space in readable(self.pages_due().await) {
                if let Err(error) = self.keep_page(space).await {
                    rtk_env::log::note!(
                        Debug,
                        rtk_env::log::Step::Worker,
                        "no page kept for a move of the space",
                        space,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                }
            }
            // A right can also run out by itself.
            tokio::select! {
                result = changes.changed() => if result.is_err() { return; },
                () = tokio::time::sleep(LOOK_AGAIN) => {}
            }
            tokio::time::sleep(SETTLE).await;
        }
    }

    /// The spaces of this session whose server may be replaced, without a page that says by whom.
    async fn pages_due(&self) -> Result<Vec<SpaceId>> {
        let only = self.successor_space;
        self.endpoint
            .run(move |ctx| {
                let mut spaces = Vec::new();
                for (_, space) in ctx.tx.scan::<SpaceId>(WANTED, &[])? {
                    let served = match only {
                        Some(own) => own == space,
                        // The home session also carries what a partner's server orders.
                        None => crate::succession::session_key(ctx.tx, space)?.is_none(),
                    };
                    if served
                        && ctx.inner.read_to_end.contains(&space, None)
                        && page_due(ctx, space)?
                    {
                        spaces.push(space);
                    }
                }
                Ok(spaces)
            })
            .await
    }

    async fn keep_page(&self, space: SpaceId) -> Result<()> {
        let query = self
            .endpoint
            .run(move |ctx| {
                let mut nonce = [0; 32];
                ctx.rng.fill_bytes(&mut nonce);
                Ok(rtk_proto::endpoint_feeds::FeedQuery {
                    control_after: Some(Seq(u64::MAX)),
                    nonce,
                    device: ctx.inner.device,
                    spaces: vec![space],
                    cursors: Vec::new(),
                })
            })
            .await?;
        self.custodian_page(query).await.map(drop)
    }

    async fn grants_due(&self) -> Result<Vec<SpaceId>> {
        self.endpoint
            .run(|ctx| {
                let mut spaces = Vec::new();
                for (_, space) in ctx.tx.scan::<SpaceId>(WANTED, &[])? {
                    let Some(record) = crate::space::find(ctx.tx, space)? else {
                        continue;
                    };
                    let policy: Option<BrokerPolicy> =
                        ctx.tx.get(crate::join::BROKER_POLICY, space.as_bytes())?;
                    if let Some(policy) = policy
                        && ctx.inner.read_to_end.contains(&space, None)
                        && due(ctx, &record, &policy)?.is_some()
                    {
                        spaces.push(space);
                    }
                }
                Ok(spaces)
            })
            .await
    }
}

impl Endpoint {
    /// Whether the page kept for a move of `space` is one that `key` signed.
    #[cfg(feature = "test-support")]
    pub async fn page_signed_by(
        &self,
        space: SpaceId,
        key: rtk_crypto::VerifyingKey,
    ) -> Result<bool> {
        self.run(move |ctx| {
            let Some(held) = server_page(ctx.tx, space)? else {
                return Ok(false);
            };
            let page: Signed<rtk_proto::endpoint_feeds::FeedSnapshot> =
                rtk_codec::from_slice(&held.page)?;
            Ok(page.verify(&key).is_ok())
        })
        .await
    }

    /// The journal's receipt for the attempt `request` names, with what opens its commitments and
    /// the approvals it consumed. `None` for a use that journals nothing. The receipt is the one
    /// kept here ([`crate::BrokerClient::attempt_proof`]).
    pub async fn attempt_proof(&self, request: &UseRequest) -> Result<Option<Box<AttemptProof>>> {
        let UseEffect::Journaled { attempt_id, .. } = request.effect else {
            return Ok(None);
        };
        let (space, request) = (request.space, request.request_id);
        // A step says itself what it uses: the arguments of its request name the run.
        let step = self
            .inner
            .step_receipts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&attempt_id)
            .cloned()
            .flatten();
        self.run(move |ctx| {
            let missing = || SdkError::Outcome(Outcome::JournalUnavailable);
            let (journaled, args) = match step {
                Some(step) => (step.journaled, step.args),
                None => (
                    crate::effect::receipt_of(ctx, space, request, attempt_id)?
                        .ok_or_else(missing)?,
                    crate::request::args(ctx.tx, space, request)?,
                ),
            };
            let held = crate::request::load(ctx.tx, space, request)?.ok_or_else(missing)?;
            let key = crate::request::effect_key(ctx.tx, space, request)?;
            let approvals = crate::approval::held_for(
                ctx,
                space,
                request,
                Some(journaled.event.approvals()),
                |owner| owner == (space, request),
            )?
            .into_iter()
            .map(|(held, _)| held.approval)
            .collect();
            Ok(Some(Box::new(AttemptProof {
                space,
                scope: Some(crate::ceremony::operation_scope(
                    &held.op,
                    &args,
                    held.message(),
                )?),
                event: journaled.event,
                position: journaled.position,
                commit: journaled.commit,
                opening: EffectOpening::new(
                    &key,
                    journaled.epoch,
                    held.op.clone(),
                    args.to_vec(),
                    journaled.target,
                    journaled.uses,
                ),
                approvals,
                request: held.header.clone(),
            })))
        })
        .await
    }
}
