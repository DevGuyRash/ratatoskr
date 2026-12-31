//! What this endpoint hands its principal's custodian so that it can judge a use itself
//! (PRD §7.11 "Using a secret" steps 3 and 4): the grants and stops of a space, signed by whoever
//! may publish its policy, and the journal's receipt for an attempt.
//!
//! The space's sequencer holds only a signed digest of the grants ([`GrantAnchor`]). A publisher
//! sends what it stands for to the members as a sealed control, because nobody can work out later
//! what held at an earlier position. Each device keeps those it received and shows its custodian
//! the one the sequencer's signed page names.
use crate::endpoint::Ctx;
use crate::space::SpaceRecord;
use crate::{Endpoint, Result, SdkError};
use rtk_broker::SpacePolicy as BrokerPolicy;
use rtk_proto::custody::{AttemptProof, EffectOpening, GrantAnchor, Openings, UseGrants};
use rtk_proto::{Payload, Signed, UseEffect, UseRequest};
use rtk_types::{Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use std::collections::{BTreeMap, BTreeSet};

/// The opening of a published anchor, for every member.
pub(crate) const CONTROL: &str = "rtk-sdk.custody-grants/1";
/// The openings this device holds, by space and digest.
const GRANTS: &str = "custody-grants";
/// The controls the sequencer lists beside the latest anchor, by space.
const LISTED: &str = "custody-listed-controls";
/// The sequencer lists a bounded number of them. New grants well before that keep the list short.
const RENEW_AFTER: usize = 64;

/// The positions of the controls that take something away, and of the latest that changes who may.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Listed {
    controls: BTreeSet<Seq>,
    authority: Option<Seq>,
}

fn grants_key(space: SpaceId, digest: &[u8; 32]) -> Vec<u8> {
    [space.as_bytes().as_slice(), digest.as_slice()].concat()
}

/// The control `payload` at `seq` takes something away, so the sequencer lists it. Grants signed
/// before a change of authority are out of date, even if they turn out the same.
pub(crate) fn listed(ctx: &Ctx<'_>, space: SpaceId, seq: Seq, payload: &Payload) -> Result<()> {
    if !crate::state_control::takes_away(payload) {
        return Ok(());
    }
    let mut listed: Listed = ctx.tx.get(LISTED, space.as_bytes())?.unwrap_or_default();
    if listed.controls.len() < RENEW_AFTER {
        listed.controls.insert(seq);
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
        policy_signature: record.policy_statement.signature,
    })
}

/// Sign the grants anew in `policy`, which is about to be published, where they no longer say what
/// holds. Only a publisher of the policy may; anybody else leaves the anchor as it is.
pub(crate) fn anchor(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    policy: &mut BrokerPolicy,
) -> Result<()> {
    use rtk_broker::policy::{holds, rights};
    let mine = policy.rights_at(ctx.principal()?, ctx.now);
    if !record.is_operational() || !(holds(&mine, rights::ADMIN) || holds(&mine, rights::ROLE_EDIT))
    {
        return Ok(());
    }
    let grants = grants(ctx, record)?;
    let digest = grants.digest()?;
    if let Some(held) = policy.custody.as_ref().map(|held| &held.statement) {
        let mut listed: Listed = ctx
            .tx
            .get(LISTED, record.space.as_bytes())?
            .unwrap_or_default();
        listed.controls = listed
            .controls
            .split_off(&Seq(held.through.0.saturating_add(1)));
        let changed = listed.authority.is_some_and(|seq| seq > held.through);
        let full = listed.controls.len() >= RENEW_AFTER;
        ctx.tx.put(LISTED, record.space.as_bytes(), &listed)?;
        // Another publisher may be ahead of this device: its grants take in more.
        if record.cursor < held.through || held.grants == digest && !changed && !full {
            return Ok(());
        }
    }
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
/// controls it lists say. Nothing where this device cannot show the grants; the custodian then
/// admits no use, and says so.
pub(crate) fn openings(
    ctx: &Ctx<'_>,
    space: SpaceId,
    snapshot: &[u8],
) -> Result<Option<Box<Openings>>> {
    let page: Signed<rtk_proto::endpoint_feeds::FeedSnapshot> = rtk_codec::from_slice(snapshot)?;
    let Some(head) = &page.statement.custody else {
        return Ok(None);
    };
    let named = grants_key(space, &head.anchor.statement.grants);
    let Some(grants) = ctx.tx.get::<UseGrants>(GRANTS, &named)? else {
        return Ok(None);
    };
    let mut controls = BTreeMap::new();
    for mark in &head.controls {
        if let Some(body) = crate::receive::message_body(ctx.tx, space, mark.seq)?
            && let Some(padded) = crate::receive::as_sent(&mark.header.statement, &body)
        {
            controls.insert(mark.seq, serde_bytes::ByteBuf::from(padded.to_vec()));
        }
    }
    Ok(Some(Box::new(Openings { grants, controls })))
}

impl Endpoint {
    /// The journal's receipt for the attempt `request` names, with what opens its commitments and
    /// the approvals it consumed. `None` for a use that journals nothing.
    pub async fn attempt_proof(&self, request: &UseRequest) -> Result<Option<Box<AttemptProof>>> {
        let UseEffect::Journaled { attempt_id, .. } = request.effect else {
            return Ok(None);
        };
        let (space, request) = (request.space, request.request_id);
        self.run(move |ctx| {
            let missing = || SdkError::Outcome(Outcome::JournalUnavailable);
            let journaled =
                crate::effect::receipt_of(ctx, space, request, attempt_id)?.ok_or_else(missing)?;
            let held = crate::request::load(ctx.tx, space, request)?.ok_or_else(missing)?;
            let args = crate::request::args(ctx.tx, space, request)?;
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
                ),
                approvals,
            })))
        })
        .await
    }
}
