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
use rtk_types::{Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// The opening of a published anchor, for every member.
pub(crate) const CONTROL: &str = "rtk-sdk.custody-grants/1";
/// The openings this device holds, by space and digest.
const GRANTS: &str = "custody-grants";
/// The spaces in which a member was given a secret. Only those need grants for a custodian, and
/// each publication raises the policy's generation for everybody.
const WANTED: &str = "custody-grants-wanted";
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
    let changed = seen(ctx, record.space)?;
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
    })
}

/// The last control that changes who may do what which this device applied in `space`.
fn seen(ctx: &Ctx<'_>, space: SpaceId) -> Result<Seq> {
    let listed: Option<Listed> = ctx.tx.get(LISTED, space.as_bytes())?;
    Ok(listed.and_then(|listed| listed.authority).unwrap_or(Seq(0)))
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
/// roles nor the policy.
pub(crate) fn tell(ctx: &Ctx<'_>, record: &SpaceRecord, payload: &mut Payload) -> Result<()> {
    let Some((name, body)) = crate::state_control::of(payload)
        .filter(|(name, _)| crate::state_control::changes_authority(name))
    else {
        return Ok(());
    };
    // Without it a custodian waits for new grants.
    let Some(shift) = shift(ctx, record, name, body)? else {
        return Ok(());
    };
    let told = shift.wrap(body)?;
    if let Payload::Control(rtk_proto::ControlPayload::Domain { body, .. }) = payload {
        *body = told;
    }
    Ok(())
}

/// What the change `name` does. Everybody whose right hangs on what it takes counts as losing it, even
/// where another role still confers the same: somebody else may be taking that one at this moment.
/// None where this device cannot tell whom it concerns.
fn shift(ctx: &Ctx<'_>, record: &SpaceRecord, name: &str, body: &[u8]) -> Result<Option<Shift>> {
    use crate::governance::{Conferral, GrantIssuance, RoleEdit, RoleMutation};
    let now = ctx.now;
    let mut shift = Shift {
        seen: seen(ctx, record.space)?,
        ..Shift::default()
    };
    // This device's own earlier changes may be on their way still, and may yet be refused.
    let mut ahead = record.policy.clone();
    for change in crate::outbox::open_changes(ctx.tx, record.space)? {
        if let Some((name, body)) = crate::state_control::of(&change) {
            crate::governance::anticipate(&mut ahead, name, body)?;
        }
    }
    let concerns = |rights: &BTreeSet<rtk_policy::Right>| {
        asked().any(|right| crate::governance::covers(rights, right))
    };
    for policy in [&record.policy, &ahead] {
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
                shift.loses.extend(policy.rights.keys().filter(|principal| {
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
        || policy.custody.is_none() && !ctx.tx.exists(WANTED, record.space.as_bytes())?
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
    Ok(Ok(Some(Box::new(Openings { grants, controls }))))
}
/// A page names grants or a control that this device cannot show.
pub(crate) struct Unknown;

impl crate::BrokerClient {
    /// Keep the signed grants of the spaces this device publishes the policy of in step with what
    /// it applied: a member's custodian admits no use after a change of rights until it has them.
    pub(crate) async fn keep_grants(&self) {
        let mut status = self.status();
        let mut changes = self.endpoint.changes();
        loop {
            if status
                .wait_for(crate::client::ClientStatus::in_session)
                .await
                .is_err()
            {
                return;
            }
            changes.borrow_and_update();
            for space in self.grants_due().await.unwrap_or_default() {
                if let Err(error) = self.endpoint.align_broker_rights(self, space).await {
                    tracing::debug!(target: "rtk_sdk", outcome = %rtk_types::HasOutcome::outcome(&error), "grants not published yet");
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
    /// The journal's receipt for the attempt `request` names, with what opens its commitments and
    /// the approvals it consumed. `None` for a use that journals nothing.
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
