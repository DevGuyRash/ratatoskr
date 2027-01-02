//! What the custodian finds out for itself about a use (PRD §7.11 "Using a secret" steps 3 and 4,
//! the zero-trust table): the caller's right in the space, the stops in force there, the approvals
//! an operation needs and the durable journal entry of its attempt.
//!
//! The sequencer's key is pinned when the custodian's process starts. From then on the gate's own
//! word ([`GateFacts`]) can only refuse more, never allow. The grants and the stops at a position
//! are signed by a publisher of the space's policy, and the signed feed page names every later
//! message that takes something away, so a gate cannot leave out a stop. The gate only supplies
//! what the page commits to and does not show: the grants, and what those messages say.
//!
//! What such a message takes counts at once, from whom it says and from nobody else, so work goes
//! on while no publisher's program runs. A stop that this custodian saw stays until it sees the
//! message that lifts it, whatever newer grants say ([`Watch`]).
//!
//! A custodian embedded in a program without a broker pins no key and has nobody to ask but that
//! program.
use crate::adapter::ParamMap;
use crate::protocol::{GateFacts, UseCall};
use crate::state::HandleRecord;
use crate::{Custodian, Error, Result};
use rtk_crypto::VerifyingKey;
use rtk_delivery::{ApprovalBook, ApprovalCandidate, ApprovalContext};
use rtk_proto::custody::{
    ADMISSIONS_ENDED_CONTROL, ANDON_CONTROL, Andon, AndonScope, AttemptProof, ControlMark,
    CustodyHead, CustodyMember, GrantAnchor, LEGACY_ANDON_CONTROL, Openings, Shift, UseGrants,
    change, changes_authority, holds,
};
use rtk_proto::{ControlPayload, Payload, UseEffect};
use rtk_secrets::policy::Parameter;
use rtk_types::{
    DeviceId, EffectClass, Outcome, PrincipalId, SecretHandleId, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A right a member needs in the secret's space.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Needed {
    Use,
    Share,
}

/// The longest that a control may be younger than and still be asked for. An endpoint may have
/// deleted an older one with everything else its space no longer keeps.
const CONTROLS_KEPT: rtk_types::DurationMs = rtk_types::DurationMs::from_days(30);

/// A stop raised or lifted, as one control says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Act {
    sender: PrincipalId,
    scope: AndonScope,
    control: Option<rtk_proto::AndonControl>,
    state: Andon,
}
type Stops = BTreeMap<AndonScope, Andon>;
fn act_on(stops: &mut Stops, act: &Act) {
    let stop = stops.entry(act.scope).or_default();
    stop.update(act.control, act.state);
    if !stop.engaged() {
        stops.remove(&act.scope);
    }
}

/// The stops this custodian saw being raised and not lifted. A stop ends only by the control that
/// lifts it: grants that no longer name one do not end it, whoever signed them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Watch {
    stops: Stops,
    /// Where each scope was last raised.
    raised: BTreeMap<AndonScope, Seq>,
    /// Who could raise and lift one by the last grants, for what came before the next ones.
    operators: BTreeMap<PrincipalId, Option<Timestamp>>,
    /// Those by somebody who may have gained the right after the grants of their time. The next
    /// grants tell.
    unsure: BTreeMap<Seq, Act>,
    /// The grants whose signature was checked last. They stand when their signer has left.
    signed: Option<GrantAnchor>,
    /// The last control taken in. The next page starts behind it.
    pub(crate) through: Seq,
}

impl Watch {
    /// The same where the space's history goes on after `end` under another server. What the former
    /// one listed later was never said, but a stop that was seen stays until somebody lifts it.
    pub(crate) fn until(mut self, end: Seq) -> Self {
        for raised in self.raised.values_mut() {
            *raised = (*raised).min(end);
        }
        self.unsure.retain(|seq, _| *seq <= end);
        self.through = self.through.min(end);
        self
    }

    fn take(&mut self, seq: Seq, act: &Act) {
        act_on(&mut self.stops, act);
        if act.state.engaged() {
            self.raised.insert(act.scope, seq);
        }
    }
}

/// The authority of the secret's space as its latest signed page shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Authority {
    grants: UseGrants,
    stops: Stops,
    members: BTreeMap<DeviceId, CustodyMember>,
    /// Who may have lost a right since the grants were signed, by a control or by leaving.
    lost: BTreeSet<PrincipalId>,
    /// A control took something away and does not say from whom.
    unclear: bool,
}
impl Authority {
    /// Read a verified page's evidence for `space`, which was asked for behind `asked`, from where
    /// `before` left off. Anything it commits to that the gate does not show, or shows differently,
    /// refuses: it may be the stop. A page that others follow admits nobody.
    pub(crate) fn read(
        space: SpaceId,
        reader: DeviceId,
        head: &CustodyHead,
        shown: Openings,
        before: Step,
        asked: Seq,
        now: Timestamp,
    ) -> Result<Step> {
        let Step { watch, reading, .. } = before;
        let anchor = &head.anchor.statement;
        match head.members.get(&anchor.issuer) {
            Some(issuer) => {
                head.anchor
                    .verify(&issuer.key)
                    .map_err(|_| Error::new(Outcome::SignatureInvalid, "grants signature"))?;
            }
            None if watch.as_ref().and_then(|watch| watch.signed.as_ref()) == Some(anchor) => {}
            None => {
                return Err(Error::new(
                    Outcome::PolicyInputStale,
                    "grants of a former member",
                ));
            }
        }
        if anchor.space != space
            || shown.grants.digest().map_err(|_| Outcome::Malformed)? != anchor.grants
        {
            return Err(Error::new(Outcome::SignatureInvalid, "grants opening"));
        }
        let gone = gone(&shown.grants, &head.members, anchor.through);
        let mut reading = match reading {
            Some(reading) if reading.anchor == *anchor && reading.through == asked => reading,
            _ => {
                // What this custodian has yet to see of the time before the grants comes first. What
                // it saw beyond them is read once more.
                let from = watch
                    .as_ref()
                    .map(|watch| watch.through)
                    .filter(|through| *through <= anchor.through)
                    .unwrap_or(FROM_THE_GRANTS);
                if asked != from || head.more && head.controls.is_empty() {
                    return Ok(Step {
                        watch,
                        reading: None,
                        after: from,
                        more: true,
                        authority: None,
                    });
                }
                Reading {
                    anchor: anchor.clone(),
                    through: asked,
                    gave: Vec::new(),
                    approvals: None,
                    authority: Self {
                        lost: BTreeSet::new(),
                        stops: shown.grants.stops.clone(),
                        grants: shown.grants,
                        members: BTreeMap::new(),
                        unclear: false,
                    },
                }
            }
        };
        let authority = &mut reading.authority;
        authority.lost.extend(gone);
        authority.members.clone_from(&head.members);
        // The first page of a space: what was before it is the signer's word alone.
        let first = watch.is_none();
        let mut watch = watch.unwrap_or_else(|| Watch {
            stops: authority.grants.stops.clone(),
            raised: BTreeMap::new(),
            operators: BTreeMap::new(),
            unsure: BTreeMap::new(),
            signed: None,
            through: anchor.through,
        });
        let seen = watch.through;
        watch.signed = Some(anchor.clone());
        // These grants say whether somebody had the right that the last ones did not name.
        for (seq, act) in std::mem::take(&mut watch.unsure) {
            if seq > anchor.through {
                watch.unsure.insert(seq, act);
            } else if holds(&authority.grants.operators, act.sender, now) {
                // An end counts for what was raised before it.
                if act.state.engaged()
                    || watch
                        .raised
                        .get(&act.scope)
                        .is_none_or(|raised| *raised < seq)
                {
                    watch.take(seq, &act);
                }
            } else {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Custodian,
                    "a stop or its end does not count: the space's grants do not name who sent it",
                    raised = act.state.engaged()
                );
            }
        }
        let mut lost_before = BTreeSet::new();
        for mark in &head.controls {
            if mark.header.statement.space != space {
                return Err(Error::new(
                    Outcome::SignatureInvalid,
                    "control of another space",
                ));
            }
            let current = mark.seq > anchor.through;
            let Some(padded) = shown.controls.get(&mark.seq) else {
                // Nobody can read what was sent before their device came in, or is long deleted.
                let unreadable = head
                    .members
                    .get(&reader)
                    .is_none_or(|own| mark.seq < own.since)
                    || now.saturating_since(mark.at) > CONTROLS_KEPT;
                if !current && unreadable {
                    rtk_env::log::note!(
                        Info,
                        rtk_env::log::Step::Custodian,
                        "a control this device cannot read may have been a stop; the grants decide"
                    );
                    continue;
                }
                return Err(Error::new(
                    Outcome::PolicyInputStale,
                    "the gate cannot show a control that may be a stop",
                ));
            };
            let body = mark
                .open(padded)
                .map_err(|outcome| Error::new(outcome, "control opening"))?;
            let Payload::Control(ControlPayload::Domain { name, body }) = body.payload else {
                continue;
            };
            if changes_authority(&name) {
                if name == ADMISSIONS_ENDED_CONTROL {
                    continue;
                }
                // The grants already say what an earlier one left. Who could lift a stop until
                // then lost that at its place.
                if current {
                    reading.shifts(mark, &body);
                } else if mark.seq > seen
                    && let Ok((Some(shift), _)) = Shift::split(&body)
                {
                    lost_before.extend(shift.loses);
                }
                continue;
            }
            if name != ANDON_CONTROL && name != LEGACY_ANDON_CONTROL {
                continue;
            }
            let Ok((scope, control, state)) = change(&name, &body) else {
                continue;
            };
            let act = Act {
                sender: mark.sender,
                scope,
                control,
                state,
            };
            let widened = !reading.gave.is_empty();
            let authority = &mut reading.authority;
            // Whoever these grants name is believed, and of whoever the last ones named what came
            // before these. A stop counts from anybody who may have the right.
            let named = holds(&authority.grants.operators, mark.sender, mark.at);
            let named_before = !current && holds(&watch.operators, mark.sender, mark.at);
            let counts = if state.engaged() {
                named || named_before
            } else if current {
                named && authority.may_lift(mark, anchor.through)
            } else {
                named || named_before && !lost_before.contains(&mark.sender)
            };
            if current && (counts || widened && state.engaged()) {
                act_on(&mut authority.stops, &act);
            }
            if mark.seq > seen {
                if counts {
                    watch.take(mark.seq, &act);
                } else if widened {
                    watch.unsure.insert(mark.seq, act);
                } else {
                    rtk_env::log::note!(
                        Refused,
                        rtk_env::log::Step::Custodian,
                        "a stop or its end does not count: the space's grants do not name who sent it",
                        raised = state.engaged()
                    );
                }
            }
        }
        // One that is read once more moves nothing back.
        watch.through = if first {
            head.through
        } else {
            seen.max(head.through)
        };
        reading.through = head.through;
        if head.more {
            watch.operators.retain(|who, _| !lost_before.contains(who));
            return Ok(Step {
                watch: Some(watch),
                after: reading.through,
                reading: Some(reading),
                more: true,
                authority: None,
            });
        }
        let mut authority = reading.authority.clone();
        let stops = &mut authority.stops;
        watch.operators = authority.grants.operators.clone();
        watch
            .operators
            .retain(|who, _| !authority.lost.contains(who));
        for (scope, seen) in &watch.stops {
            let stop = stops.entry(*scope).or_default();
            if (seen.pause_dispatch && !stop.pause_dispatch)
                || (seen.stop_execution && !stop.stop_execution)
            {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Custodian,
                    "the space's grants leave out a stop that nobody lifted; it stays in force",
                    pause = seen.pause_dispatch,
                    stop = seen.stop_execution
                );
            }
            stop.pause_dispatch |= seen.pause_dispatch;
            stop.stop_execution |= seen.stop_execution;
        }
        Ok(Step {
            watch: Some(watch),
            after: reading.through,
            reading: Some(reading),
            more: false,
            authority: Some(authority),
        })
    }
}

/// What the custodian holds of a space's signed evidence after a page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Step {
    /// The stops it saw in the space, across all grants.
    pub(crate) watch: Option<Watch>,
    reading: Option<Reading>,
    /// Where the next page starts.
    pub(crate) after: Seq,
    /// That page is needed before anybody is admitted.
    pub(crate) more: bool,
    /// Who may do what, and what is stopped, once everything was read.
    pub(crate) authority: Option<Authority>,
}
impl Step {
    /// Before the first page. What was seen of the space for another secret holds here too.
    pub(crate) fn new(watch: Option<Watch>) -> Self {
        Self {
            after: watch
                .as_ref()
                .map_or(FROM_THE_GRANTS, |watch| watch.through),
            watch,
            ..Self::default()
        }
    }
    /// After a page that proved nothing. The same is asked again.
    pub(crate) fn unproven(self) -> Self {
        Self {
            more: false,
            authority: None,
            ..self
        }
    }
}
/// The cursor that asks for the controls after the signed grants.
const FROM_THE_GRANTS: Seq = Seq(u64::MAX);

/// How far the controls since the space's signed grants were read. There may be any number of them
/// while no publisher's program runs, so each page goes on from the last one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Reading {
    anchor: GrantAnchor,
    /// The last control read.
    through: Seq,
    /// What the grants and the controls read so far leave.
    authority: Authority,
    /// The latest control since the grants that may have given somebody something, and the latest by
    /// another device than that one's.
    gave: Vec<(Seq, DeviceId)>,
    /// The latest one since the grants that said what the space asks before an external effect.
    approvals: Option<Seq>,
}
impl Reading {
    /// Take away what the control `mark` took, by what it says itself. Members refuse one that leaves
    /// something out.
    fn shifts(&mut self, mark: &ControlMark, body: &[u8]) {
        let authority = &mut self.authority;
        // Members ignore a change by somebody who may not make it. Who gained that is not known.
        if self.gave.is_empty() && !holds(&authority.grants.editors, mark.sender, mark.at) {
            return;
        }
        let device = mark.header.statement.sender_device;
        let shift = Shift::split(body).ok().and_then(|(shift, _)| shift);
        if shift.as_ref().is_none_or(|shift| shift.gives) {
            self.gave.retain(|(_, by)| *by != device);
        }
        let Some(shift) = shift else {
            authority.unclear = true;
            self.gave.insert(0, (mark.seq, device));
            self.gave.truncate(2);
            return;
        };
        // Its sender did not know yet who else holds what it took.
        authority.unclear |= authority.grants.changed > shift.seen
            || self
                .gave
                .iter()
                .any(|(seq, by)| *seq > shift.seen && *by != device);
        authority.lost.extend(shift.loses);
        if let Some(need) = shift.approvals {
            let grants = &mut authority.grants;
            // What is asked for less counts once the grants say so. Its sender counts the generation on
            // from the last change it knew.
            let unknown = self.approvals.is_some_and(|seq| seq > shift.seen);
            let after = grants.generation.0.saturating_add(unknown.into());
            grants.generation = need.generation.max(rtk_types::Generation(after));
            grants.approvals_on_e3 |= need.on_e3;
            grants.threshold = grants.threshold.max(need.threshold);
            self.approvals = Some(mark.seq);
        }
        if shift.gives {
            self.gave.insert(0, (mark.seq, device));
            self.gave.truncate(2);
        }
    }
}
impl Authority {
    /// Whether whoever sent `mark` still had the right to lift a stop that the grants name.
    fn may_lift(&self, mark: &ControlMark, through: Seq) -> bool {
        let returned = self
            .members
            .values()
            .filter(|member| member.principal == mark.sender)
            .map(|member| member.since)
            .min()
            .is_some_and(|since| since > through && mark.seq >= since);
        // Whoever left afterwards had it when they sent this.
        let present = self
            .members
            .values()
            .any(|member| member.principal == mark.sender);
        !returned && !(present && self.lost.contains(&mark.sender))
    }

    fn device(&self, device: DeviceId) -> Option<(PrincipalId, VerifyingKey)> {
        self.members
            .get(&device)
            .map(|member| (member.principal, member.key))
    }

    /// Whether `caller` holds the right now and nothing stops its work.
    fn admits(&self, needed: Needed, caller: PrincipalId, now: Timestamp) -> Result<()> {
        if self.unclear {
            return Err(Error::new(
                Outcome::PolicyInputStale,
                "a right ended, and the space's grants do not say yet whose",
            ));
        }
        let rights = match needed {
            Needed::Use => &self.grants.users,
            Needed::Share => &self.grants.sharers,
        };
        if !holds(rights, caller, now) || self.lost.contains(&caller) {
            return Err(Error::policy("the space's grants do not name the caller"));
        }
        if [AndonScope::Space, AndonScope::Principal(caller)]
            .iter()
            .any(|scope| self.stops.get(scope).is_some_and(|stop| stop.engaged()))
        {
            return Err(Error::policy("a stop is in force for the caller"));
        }
        Ok(())
    }

    /// Whether `person` may decide about a request that changes who may do what with the secret of
    /// `creator`: the creator, or whoever may share it, where the space takes their approval.
    #[cfg(feature = "adapter-aws")]
    fn decides(&self, person: PrincipalId, creator: PrincipalId, now: Timestamp) -> bool {
        !self.lost.contains(&person)
            && holds(&self.grants.approvers, person, now)
            && (person == creator || holds(&self.grants.sharers, person, now))
    }

    /// The principal whose signed request `proof` is for.
    fn requester(&self, proof: &AttemptProof) -> Result<PrincipalId> {
        let header = &proof.request.statement;
        let (principal, key) = self
            .device(header.sender_device)
            .ok_or_else(|| Error::policy("the request's sender is no member"))?;
        proof
            .request
            .verify(&key)
            .map_err(|_| Error::new(Outcome::SignatureInvalid, "request header"))?;
        if header.space != proof.space
            || header.kind != rtk_types::Kind::Request
            || header.request_id != proof.event.record().statement.request_id
        {
            return Err(Error::policy("the header is of another request"));
        }
        Ok(principal)
    }

    /// The approvals an attempt consumed, where the space asks for them before an external effect.
    fn approved(&self, proof: &AttemptProof, space: SpaceId) -> Result<()> {
        let record = &proof.event.record().statement;
        if !self.grants.approvals_on_e3 || record.effect_class != EffectClass::E3 {
            return Ok(());
        }
        let missing = || Error::new(Outcome::PolicyDenied, "the approvals the space asks for");
        // Nobody approves what they asked for (§6.9).
        let requester = self.requester(proof)?;
        // Judged at the commit point: what expired after it was still given (§6.9).
        let at = record.time;
        let candidates: Vec<_> = proof
            .approvals
            .iter()
            .filter_map(|approval| {
                let principal = approval.statement.approver_principal;
                self.members
                    .values()
                    .find(|member| {
                        member.principal == principal && approval.verify(&member.key).is_ok()
                    })
                    .map(|member| ApprovalCandidate {
                        approval: approval.clone(),
                        key: member.key,
                        principal,
                        bridge_asserted: false,
                        standing_fresh: true,
                        ceremony_confirmed: false,
                        separation: rtk_types::ControllerSeparation::Cc3,
                        human: false,
                    })
            })
            .collect();
        let plan = ApprovalBook::default()
            .evaluate(
                &ApprovalContext {
                    space,
                    policy_generation: self.grants.generation,
                    op: proof.opening.op.clone(),
                    args: proof.opening.args.clone(),
                    scope: proof.scope.clone().ok_or_else(missing)?,
                    request: record.request_id,
                    request_generation: rtk_types::Generation(1),
                    named_approvers: self
                        .grants
                        .approvers
                        .iter()
                        .filter(|(member, end)| {
                            **member != requester
                                && !self.lost.contains(member)
                                && end.is_none_or(|end| at < end)
                        })
                        .map(|(member, _)| *member)
                        .collect(),
                    threshold: self.grants.threshold.max(1),
                    authority: Ok(()),
                    human_required: false,
                },
                &candidates,
                at,
            )
            .map_err(|_| missing())?;
        if plan.digests().is_subset(proof.event.approvals()) {
            Ok(())
        } else {
            Err(missing())
        }
    }
}

/// Who left since the grants, and whose right rests on a device that did. Whoever came back since
/// then holds nothing that these grants name.
fn gone(
    grants: &UseGrants,
    members: &BTreeMap<DeviceId, CustodyMember>,
    through: Seq,
) -> BTreeSet<PrincipalId> {
    let stayed = |member: &CustodyMember| member.since <= through;
    let named = [
        &grants.users,
        &grants.sharers,
        &grants.approvers,
        &grants.operators,
    ];
    let mut lost: BTreeSet<_> = named
        .iter()
        .flat_map(|rights| rights.keys())
        .filter(|principal| {
            !members
                .values()
                .any(|member| member.principal == **principal && stayed(member))
        })
        .copied()
        .collect();
    let granted: Vec<_> = grants
        .rests_on
        .iter()
        .filter(|(_, behind)| {
            behind.iter().any(|behind| {
                lost.contains(&behind.issuer)
                    || !members
                        .values()
                        .any(|member| member.principal == behind.issuer && stayed(member))
                    || behind
                        .device
                        .is_some_and(|device| !members.get(&device).is_some_and(stayed))
            })
        })
        .map(|(principal, _)| *principal)
        .collect();
    lost.extend(granted);
    lost
}

/// Whether the committed arguments of a `secret.use` are this very use: the handle, the use, its
/// parameters and its content. A confined tool's request is committed around the credential's slot
/// alone, which differs in every session. The session that took it in says which it was.
fn commits_to(args: &[u8], call: &UseCall) -> bool {
    type Typed = (SecretHandleId, String, ParamMap);
    type Mounted = (SecretHandleId, String, Option<ParamMap>, Option<[u8; 32]>);
    let request = &call.passport.statement;
    let Ok(mut used) = rtk_codec::from_slice::<ParamMap>(&request.parameters) else {
        return false;
    };
    // The custodian checks the reservation itself, and it is made after the request.
    used.remove("reservation_sha256");
    if let Ok((handle, name, mut committed)) = rtk_codec::from_slice::<Typed>(args) {
        committed.remove("reservation_sha256");
        return handle == request.handle && name == request.use_name && committed == used;
    }
    let Ok((handle, name, committed, digest)) = rtk_codec::from_slice::<Mounted>(args) else {
        return false;
    };
    let content = used.remove("content_sha256");
    let same_content = match digest {
        None => content.is_none(),
        Some(digest) => {
            call.taken_in == Some(digest)
                || content == Some(Parameter::Text(data_encoding::HEXLOWER.encode(&digest)))
        }
    };
    handle == request.handle
        && name == request.use_name
        && same_content
        // An intercepted request has only the parameters that the policy fixes.
        && committed.is_none_or(|committed| committed == used)
}

impl Custodian {
    /// The proven authority of the secret's space, or `None` where no sequencer is pinned.
    fn authority_of<'a>(&self, record: &'a HandleRecord) -> Result<Option<&'a Authority>> {
        if self.feed_key()?.is_none() {
            return Ok(None);
        }
        record
            .feed
            .as_ref()
            .and_then(crate::feed::Progress::authority)
            .ok_or_else(|| {
                Error::new(
                    Outcome::PolicyInputStale,
                    "the space's signed grants and stops are not known here",
                )
            })
            .map(Some)
    }

    /// The one check of a caller's right, the approvals the gate judged and the stops, for a use,
    /// a grant, a reveal and a relay.
    pub(crate) fn admit_caller(
        &self,
        record: &HandleRecord,
        needed: Needed,
        caller: PrincipalId,
        facts: &GateFacts,
        now: Timestamp,
    ) -> Result<()> {
        if !facts.authority_allowed || !facts.approvals_satisfied || !facts.andon_clear {
            return Err(Error::policy("the gate refuses the caller"));
        }
        match self.authority_of(record)? {
            Some(authority) => authority.admits(needed, caller, now),
            None => Ok(()),
        }
    }

    /// Whether the proven authority lets `person` decide about a change made with the secret.
    #[cfg(feature = "adapter-aws")]
    pub(crate) fn admit_decider(
        &self,
        record: &HandleRecord,
        person: PrincipalId,
        now: Timestamp,
    ) -> Result<()> {
        let creator = record.bundle.policy.creator;
        match self.authority_of(record)? {
            Some(authority) if !authority.decides(person, creator, now) => Err(Error::policy(
                "the space's grants do not let this person decide about the change",
            )),
            _ => Ok(()),
        }
    }

    /// Whether the attempt a use names is in the journal, for this use, by a device of the caller.
    /// `resumed` is one this custodian already bound to the use; any other must be recent.
    pub(crate) fn journaled(
        &self,
        record: &HandleRecord,
        call: &UseCall,
        caller: PrincipalId,
        resumed: bool,
        now: Timestamp,
    ) -> Result<bool> {
        let request = &call.passport.statement;
        let UseEffect::Journaled {
            class,
            attempt_id,
            ext_key,
            claim_generation,
        } = &request.effect
        else {
            return Ok(false);
        };
        let Some(authority) = self.authority_of(record)? else {
            return Ok(true);
        };
        let unproven = |reason| Error::new(Outcome::JournalUnavailable, reason);
        let proof = call
            .attempt
            .as_ref()
            .ok_or_else(|| unproven("the attempt came without the journal's receipt"))?;
        let attempt = &proof.event.record().statement;
        let (principal, key) = authority
            .device(attempt.executor)
            .ok_or_else(|| Error::policy("the attempt's device is no member"))?;
        let home = self.feed_key()?.ok_or(Outcome::PolicyInputStale)?;
        let sequencer = if proof.space == record.space {
            record.sequencer.unwrap_or(home)
        } else {
            self.followed(&proof.space).map_or(home, |at| at.key)
        };
        let external = proof
            .verify(&sequencer, &key)
            .map_err(|outcome| Error::new(outcome, "attempt evidence"))?;
        let parameters = rtk_codec::from_slice::<ParamMap>(&request.parameters)?;
        let this_use = crate::adapter::use_digest(request.handle, &request.use_name, &parameters)?;
        let same_class = matches!(
            (class, attempt.effect_class),
            (rtk_proto::ExternalClass::E2, EffectClass::E2)
                | (rtk_proto::ExternalClass::E3, EffectClass::E3)
        );
        if principal != caller
            || *claim_generation != Some(attempt.claim_generation)
            || attempt.attempt_id != *attempt_id
            || attempt.request_id != request.request_id
            || !same_class
            || external != ext_key.0
            || proof.opening.uses != Some(this_use)
            // Members saw and approved the arguments. Those of a secret's own use say it too.
            || proof.opening.op == "secret.use" && !commits_to(&proof.opening.args, call)
        {
            return Err(Error::policy("the journaled attempt is for another use"));
        }
        if !resumed {
            rtk_secrets::budget::check_freshness(
                attempt.time,
                now,
                record.bundle.policy.revocation_freshness,
            )?;
            // One that is resumed was judged when it was bound.
            authority.approved(proof, proof.space)?;
        }
        Ok(true)
    }
}
