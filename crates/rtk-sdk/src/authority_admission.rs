//! The authority state a newly admitted device holds (PRD §11.3, §12.2, §12.3, §4.3).
//!
//! Role changes and grants are sequenced in the space's own order, so every member that applied
//! the same log holds the same authority state. A device admitted later cannot read that log
//! (content sealed in an epoch is readable only by its members, §3.2), and the state an
//! invitation carries is only what the inviter signed. So a newcomer starts **unestablished**:
//! the carried state is a provisional view for validating what it receives, and every
//! authority-dependent operation it would take in the space is refused with
//! `policy-input-stale` until the state is established.
//!
//! It is established by sequenced vouches. A vouch is a sealed control in which a principal that
//! was a member when the device was admitted states its complete authority state, as of the last
//! position it had applied. Every receiver, old member or newcomer, judges vouches by one rule:
//! a governance control (a role version, a pre-audit role control, a grant, a grant revocation,
//! an authority snapshot), whether it took effect or not, clears the vouches gathered for every
//! unestablished admission in its space; a vouch counts when its sender was a member at the
//! admission and has not counted since that clearing, and it was built after the admission and
//! after the last governance control; and the admission is established when two counted vouches
//! agree on the state's digest (one, when only one principal that was a member at the admission
//! remains). The newcomer then replaces its provisional view with the agreed state; an existing
//! member keeps its own and reports a disagreement.
//!
//! The committer's principal and three more of the principals that were members at the admission,
//! chosen by a digest of the space, the admission and the principal, vouch on their own when they
//! apply the admission and again after each governance control while it is unestablished; any of
//! them vouches when the newcomer asks ([`Endpoint::request_authority_state`]).

use crate::endpoint::Ctx;
use crate::governance::{GrantIssuance, LegacyRoleRecord, Replacement, RoleEdit};
use crate::space::{self, SpaceRecord};
use crate::store::kind;
use crate::{Endpoint, OutboxId, Result};
use rtk_proto::Signed;
use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The sealed control carrying a vouch.
pub(crate) const VOUCH_CONTROL: &str = "rtk-sdk.authority-vouch";
/// The sealed control in which a newcomer asks every principal present at its admission to
/// vouch.
pub(crate) const REQUEST_CONTROL: &str = "rtk-sdk.authority-request";
/// Admissions this endpoint tracks until they are established, by `space ‖ device`.
const ADMISSION: &str = "authority-admission";
/// The position of the last governance control sequenced in a space, by space.
const GOVERNANCE: &str = "authority-governance";
/// Spaces in which this endpoint owes a vouch once the current item is applied.
const DUE: &str = "authority-vouch-due";
/// The states vouched for this endpoint's own admission, by `space ‖ digest`.
const VOUCHED: &str = "authority-vouched-state";

/// How many principals beside the committer vouch without being asked.
const DESIGNATED: usize = 3;
/// The most admissions one space tracks at once.
const MAX_ADMISSIONS: usize = 64;

/// Whether a domain control's application can change a space's authority state.
pub(crate) fn is_governance(name: &str) -> bool {
    name == crate::governance::ROLE_CONTROL
        || name == crate::governance::ROLE_EDIT_CONTROL
        || name == crate::governance::GRANT_CONTROL
        || name == crate::governance::GRANT_REVOKE_CONTROL
        || name == crate::authority::CONTROL
}

/// A space's authority state (§12.1–§12.3): everything the evaluator reads besides membership.
/// Applying a governance control changes it only as a function of sequenced inputs, so every
/// member that applied the same log holds the same state and the same digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AuthorityState {
    /// The authority-snapshot generation.
    pub generation: Generation,
    /// Each principal's creator-signed authority snapshot.
    pub authority: BTreeMap<PrincipalId, Signed<crate::authority::AuthoritySnapshot>>,
    /// Each named role's current signed version.
    pub roles: BTreeMap<String, Signed<RoleEdit>>,
    /// The audited record of each named role's current version.
    pub audits: BTreeMap<String, rtk_policy::RoleEditRecord>,
    /// Pre-audit role records, which confer nothing and order their role's next version.
    pub legacy: BTreeMap<String, LegacyRoleRecord>,
    /// The live sequenced grants.
    pub grants: Vec<Signed<GrantIssuance>>,
    /// The replacement authority in force.
    pub replacement: Option<Replacement>,
    /// The space's revoked capability identifiers, each until the latest expiry of a token it
    /// can name.
    pub revoked: BTreeMap<Vec<u8>, Timestamp>,
}

impl AuthorityState {
    pub(crate) fn digest(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.sdk.authority-state",
            self,
        )?)
    }

    /// The bounds every member's own state keeps, checked on a state another member sent.
    fn check(&self, space: SpaceId) -> Result<()> {
        let roles_ok = self.roles.len() <= crate::governance::MAX_ROLES
            && self.roles.iter().all(|(name, signed)| {
                *name == signed.statement.role && signed.statement.space == space
            });
        if !roles_ok
            || self.audits.len() > crate::governance::MAX_ROLES
            || self.legacy.len() > crate::governance::MAX_ROLES
            || self.grants.len() > crate::governance::MAX_GRANTS
            || self
                .grants
                .iter()
                .any(|grant| grant.statement.space != space)
            || self.authority.len() > crate::governance::MAX_HOLDERS
            || self.revoked.len() > crate::governance::MAX_REVOKED
            || self.authority.iter().any(|(principal, snapshot)| {
                *principal != snapshot.statement.principal || snapshot.statement.space != space
            })
            || self
                .legacy
                .iter()
                .any(|(name, record)| !record.names(space, name))
        {
            return Err(Outcome::Malformed.into());
        }
        Ok(())
    }
}

/// This endpoint's authority state in `record`'s space.
pub(crate) fn capture(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<AuthorityState> {
    let policy = &record.policy;
    let mut audits = BTreeMap::new();
    for (name, signed) in &policy.roles {
        if let Some(audit) = crate::governance::audit(ctx, record.space, &signed.statement)? {
            audits.insert(name.clone(), audit);
        }
    }
    Ok(AuthorityState {
        generation: policy.generation,
        authority: policy.authority.clone(),
        roles: policy.roles.clone(),
        audits,
        legacy: crate::governance::legacy_roles(ctx, record.space)?,
        grants: policy.grants.clone(),
        replacement: policy.replacement.clone(),
        revoked: policy.revoked.clone(),
    })
}

/// Make `state` this endpoint's authority state in `space`.
fn install(ctx: &mut Ctx<'_>, space: SpaceId, state: AuthorityState) -> Result<()> {
    let mut record = space::load(ctx.tx, space)?;
    for id in state.revoked.keys() {
        ctx.tx.put(kind::GRANT_REVOKED, id, &())?;
    }
    crate::governance::replace_legacy_roles(ctx, space, &state.legacy)?;
    for (name, audit) in &state.audits {
        if let Some(signed) = state.roles.get(name) {
            crate::governance::keep_audit(ctx, &signed.statement, audit)?;
        }
    }
    record.policy.generation = state.generation;
    record.policy.authority = state.authority;
    record.policy.roles = state.roles;
    record.policy.grants = state.grants;
    record.policy.replacement = state.replacement;
    record.policy.revoked = state.revoked;
    space::store(ctx.tx, &record)
}

/// An admission this endpoint follows until it is established.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Admission {
    space: SpaceId,
    /// The admitted device and its principal.
    device: DeviceId,
    principal: PrincipalId,
    /// The position of the commit that added it.
    seq: Seq,
    /// The committer's principal.
    committer: PrincipalId,
    /// The principals with a device in the group at the admission, other than the admitted one.
    present: BTreeSet<PrincipalId>,
    /// The digest each principal vouched for since the last governance control.
    vouches: BTreeMap<PrincipalId, [u8; 32]>,
    /// Whether the newcomer asked every present principal to vouch.
    requested: bool,
    /// The last governance position at which this endpoint queued its own vouch.
    queued: Option<Seq>,
    /// Whether this is this device's own admission.
    own: bool,
}

/// A principal's sequenced statement of its authority state for one admission.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Vouch {
    space: SpaceId,
    device: DeviceId,
    admission: Seq,
    /// The last position the voucher had applied when it built the vouch.
    as_of: Seq,
    state: AuthorityState,
}

/// A newcomer's sequenced request for vouches.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Request {
    space: SpaceId,
    device: DeviceId,
    admission: Seq,
}

fn admission_key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}

fn admissions(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<Admission>> {
    Ok(ctx
        .tx
        .scan::<Admission>(ADMISSION, space.as_bytes())?
        .into_iter()
        .map(|(_, admission)| admission)
        .collect())
}

fn last_governance(ctx: &Ctx<'_>, space: SpaceId) -> Result<Seq> {
    Ok(ctx.tx.get(GOVERNANCE, space.as_bytes())?.unwrap_or(Seq(0)))
}

/// The principals that vouch without being asked: the committer's and the first
/// [`DESIGNATED`] others by a digest of the space, the admission and the principal.
fn designated(admission: &Admission) -> Result<BTreeSet<PrincipalId>> {
    let mut ranked = Vec::new();
    for principal in admission
        .present
        .iter()
        .filter(|p| **p != admission.committer)
    {
        ranked.push((
            rtk_proto::tagged_digest(
                "ratatoskr.sdk.authority-voucher",
                &(admission.space, admission.seq, principal),
            )?,
            *principal,
        ));
    }
    ranked.sort();
    Ok(ranked
        .into_iter()
        .take(DESIGNATED)
        .map(|(_, principal)| principal)
        .chain(
            admission
                .present
                .contains(&admission.committer)
                .then_some(admission.committer),
        )
        .collect())
}

/// Whether this device's authority state in `space` is established: it was not admitted there
/// through a Welcome whose state the members have not yet agreed.
pub(crate) fn established(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    Ok(!ctx
        .tx
        .exists(ADMISSION, &admission_key(space, ctx.inner.device))?)
}

/// Refuse an authority-dependent operation in `space` while this device's authority state there
/// is unestablished: the input is not here yet (§4.10, `policy-input-stale`).
pub(crate) fn require_established(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if established(ctx, space)? {
        Ok(())
    } else {
        Err(Outcome::PolicyInputStale.into())
    }
}

/// An Add commit at `seq` admitted `device` of `principal`: follow the admission until it is
/// established. `present` is every principal with a device in the group after the commit
/// other than the devices it added; `own` when this device is the one admitted.
#[allow(clippy::too_many_arguments)]
pub(crate) fn admitted(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    device: DeviceId,
    principal: PrincipalId,
    seq: Seq,
    committer: PrincipalId,
    present: BTreeSet<PrincipalId>,
    own: bool,
) -> Result<()> {
    let held = admissions(ctx, space)?;
    if held.len() >= MAX_ADMISSIONS
        && let Some(oldest) = held.iter().filter(|a| !a.own).min_by_key(|a| a.seq)
    {
        ctx.tx
            .delete(ADMISSION, &admission_key(space, oldest.device))?;
    }
    if own {
        ctx.tx.delete_prefix(VOUCHED, space.as_bytes())?;
        // Nothing before the admission is visible here: the last governance position this
        // device can know of is the admission itself.
        ctx.tx.put(GOVERNANCE, space.as_bytes(), &seq)?;
    }
    let admission = Admission {
        space,
        device,
        principal,
        seq,
        committer,
        present,
        vouches: BTreeMap::new(),
        requested: false,
        queued: None,
        own,
    };
    if !own && designated(&admission)?.contains(&ctx.principal()?) {
        ctx.tx.put(DUE, space.as_bytes(), &())?;
    }
    ctx.tx
        .put(ADMISSION, &admission_key(space, device), &admission)
}

/// The admitted device left the space: stop following its admission.
pub(crate) fn removed(ctx: &Ctx<'_>, space: SpaceId, device: DeviceId) -> Result<()> {
    ctx.tx.delete(ADMISSION, &admission_key(space, device))
}

/// A governance control was sequenced at `seq` in `space`, whether or not it takes effect: the
/// vouches gathered for every unestablished admission there describe an older state now.
pub(crate) fn governance_sequenced(ctx: &mut Ctx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    if last_governance(ctx, space)? < seq {
        ctx.tx.put(GOVERNANCE, space.as_bytes(), &seq)?;
    }
    let me = ctx.principal()?;
    for mut admission in admissions(ctx, space)? {
        admission.vouches.clear();
        if admission.own {
            ctx.tx.delete_prefix(VOUCHED, space.as_bytes())?;
        } else if admission.present.contains(&me)
            && (admission.requested || designated(&admission)?.contains(&me))
        {
            ctx.tx.put(DUE, space.as_bytes(), &())?;
        }
        ctx.tx.put(
            ADMISSION,
            &admission_key(space, admission.device),
            &admission,
        )?;
    }
    Ok(())
}

/// After an item of `space` was applied: queue the vouches this endpoint owes there, each with
/// its state as of the position just applied.
pub(crate) fn after_item(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    if !ctx.tx.exists(DUE, space.as_bytes())? {
        return Ok(());
    }
    ctx.tx.delete(DUE, space.as_bytes())?;
    let Some(record) = space::find(ctx.tx, space)? else {
        return Ok(());
    };
    // A device whose own state is not yet established has nothing to vouch for.
    if !record.is_operational() || !established(ctx, space)? {
        return Ok(());
    }
    let me = ctx.principal()?;
    let followed = admissions(ctx, space)?;
    // One device of a principal vouches for it: the lowest in the roster among its devices
    // whose own state is established, so a newly admitted device of the same principal does
    // not silence the principal's established one.
    let roster = space::roster(ctx, space)?;
    if roster
        .iter()
        .filter(|member| member.principal == me)
        .map(|member| member.device)
        .filter(|device| !followed.iter().any(|admission| admission.device == *device))
        .min()
        != Some(ctx.inner.device)
    {
        return Ok(());
    }
    let governance = last_governance(ctx, space)?;
    for mut admission in followed {
        if admission.own
            || !admission.present.contains(&me)
            || admission.vouches.contains_key(&me)
            || admission.queued == Some(governance)
            || !(admission.requested || designated(&admission)?.contains(&me))
        {
            continue;
        }
        let vouch = Vouch {
            space,
            device: admission.device,
            admission: admission.seq,
            as_of: record.cursor,
            state: capture(ctx, &record)?,
        };
        crate::outbox::queue(
            ctx,
            crate::Compose::new(
                space,
                record.main_thread,
                rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                    name: VOUCH_CONTROL.into(),
                    body: rtk_codec::to_vec(&vouch)?,
                }),
            ),
        )?;
        admission.queued = Some(governance);
        ctx.tx.put(
            ADMISSION,
            &admission_key(space, admission.device),
            &admission,
        )?;
    }
    Ok(())
}

/// The principals still in the space that were members at `admission`.
fn remaining(ctx: &mut Ctx<'_>, admission: &Admission) -> Result<usize> {
    let members: BTreeSet<PrincipalId> = space::roster(ctx, admission.space)?
        .into_iter()
        .map(|member| member.principal)
        .collect();
    Ok(admission.present.intersection(&members).count())
}

/// Apply a sequenced vouch from `sender` at `seq`, by the rule every receiver applies.
pub(crate) fn apply_vouch(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let vouch: Vouch = rtk_codec::from_slice(bytes)?;
    if vouch.space != record.space {
        return Err(Outcome::Malformed.into());
    }
    let key = admission_key(record.space, vouch.device);
    let Some(mut admission) = ctx.tx.get::<Admission>(ADMISSION, &key)? else {
        // Established already, or an admission this endpoint never saw: nothing to count.
        return Ok(());
    };
    if admission.seq != vouch.admission || !admission.present.contains(&sender) {
        return Err(Outcome::PolicyDenied.into());
    }
    // A vouch built before the last governance control describes a state that is gone.
    if vouch.as_of < admission.seq
        || vouch.as_of < last_governance(ctx, record.space)?
        || admission.vouches.contains_key(&sender)
    {
        return Ok(());
    }
    vouch.state.check(record.space)?;
    let digest = vouch.state.digest()?;
    admission.vouches.insert(sender, digest);
    if admission.own {
        ctx.tx.put(
            VOUCHED,
            &[record.space.as_bytes().as_slice(), &digest].concat(),
            &vouch.state,
        )?;
    } else if digest != capture(ctx, record)?.digest()? {
        tracing::warn!(target: "rtk_sdk", "a member vouched for an authority state this endpoint does not hold");
    }
    let needed = remaining(ctx, &admission)?.clamp(1, 2);
    let agreeing = admission
        .vouches
        .values()
        .filter(|vouched| **vouched == digest)
        .count();
    if agreeing < needed {
        return ctx.tx.put(ADMISSION, &key, &admission);
    }
    ctx.tx.delete(ADMISSION, &key)?;
    if admission.own {
        let state = ctx
            .tx
            .get::<AuthorityState>(
                VOUCHED,
                &[record.space.as_bytes().as_slice(), &digest].concat(),
            )?
            .ok_or_else(|| crate::store::missing("vouched authority state"))?;
        ctx.tx.delete_prefix(VOUCHED, record.space.as_bytes())?;
        install(ctx, record.space, state)?;
    }
    Ok(())
}

/// Whether a queued vouch or request of this device is an admission protocol fact: one for an
/// admission of this space that this endpoint follows. Such a fact may precede the confirmation
/// of the larger membership it concerns (§4.3): it discloses the space's authority state, which
/// the invitation already showed the newcomer, and nothing else.
pub(crate) fn admission_fact(
    ctx: &Ctx<'_>,
    space: SpaceId,
    name: &str,
    body: &[u8],
) -> Result<bool> {
    let (device, seq) = if name == VOUCH_CONTROL {
        match rtk_codec::from_slice::<Vouch>(body) {
            Ok(vouch) if vouch.space == space => (vouch.device, vouch.admission),
            _ => return Ok(false),
        }
    } else {
        match rtk_codec::from_slice::<Request>(body) {
            Ok(request) if request.space == space && request.device == ctx.inner.device => {
                (request.device, request.admission)
            }
            _ => return Ok(false),
        }
    };
    Ok(ctx
        .tx
        .get::<Admission>(ADMISSION, &admission_key(space, device))?
        .is_some_and(|admission| admission.seq == seq))
}

/// Apply a newcomer's sequenced request: every principal present at its admission vouches.
pub(crate) fn apply_request(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender_device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let request: Request = rtk_codec::from_slice(bytes)?;
    if request.space != record.space || request.device != sender_device {
        return Err(Outcome::PolicyDenied.into());
    }
    let key = admission_key(record.space, request.device);
    let Some(mut admission) = ctx.tx.get::<Admission>(ADMISSION, &key)? else {
        return Ok(());
    };
    if admission.seq != request.admission {
        return Err(Outcome::PolicyDenied.into());
    }
    admission.requested = true;
    if !admission.own && admission.present.contains(&ctx.principal()?) {
        ctx.tx.put(DUE, record.space.as_bytes(), &())?;
    }
    ctx.tx.put(ADMISSION, &key, &admission)
}

impl Endpoint {
    /// Whether this device's authority state in `space` is established (§12.2): a device admitted
    /// into a space holds no authority state there until the members present at its admission
    /// have agreed on it, and its authority-dependent operations there answer
    /// `policy-input-stale` until then.
    pub async fn authority_established(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| {
            space::load(ctx.tx, space)?;
            established(ctx, space)
        })
        .await
    }

    /// Ask every principal that was a member when this device was admitted into `space` to
    /// vouch for the space's authority state, so a vouch that was withheld or lost does not hold
    /// the device unestablished. Returns the queued request, or nothing when the state is
    /// established.
    pub async fn request_authority_state(&self, space: SpaceId) -> Result<Option<OutboxId>> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let Some(admission) = ctx
                .tx
                .get::<Admission>(ADMISSION, &admission_key(space, ctx.inner.device))?
            else {
                return Ok(None);
            };
            let request = Request {
                space,
                device: ctx.inner.device,
                admission: admission.seq,
            };
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: REQUEST_CONTROL.into(),
                        body: rtk_codec::to_vec(&request)?,
                    }),
                ),
            )
            .map(Some)
        })
        .await
    }

    /// The spaces in which this device's authority state is not yet established.
    pub async fn unestablished_spaces(&self) -> Result<Vec<SpaceId>> {
        self.run(|ctx| {
            let mut spaces = Vec::new();
            for record in space::all(ctx.tx)? {
                if !established(ctx, record.space)? {
                    spaces.push(record.space);
                }
            }
            Ok(spaces)
        })
        .await
    }
}
