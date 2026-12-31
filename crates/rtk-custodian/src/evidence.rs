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
//! A custodian embedded in a program without a broker pins no key and has nobody to ask but that
//! program.
use crate::adapter::ParamMap;
use crate::protocol::{GateFacts, UseCall};
use crate::state::HandleRecord;
use crate::{Custodian, Error, Result};
use rtk_crypto::VerifyingKey;
use rtk_delivery::{ApprovalBook, ApprovalCandidate, ApprovalContext};
use rtk_proto::custody::{
    ANDON_CONTROL, Andon, AndonScope, AttemptProof, CustodyHead, LEGACY_ANDON_CONTROL, Openings,
    UseGrants, change, changes_authority, holds,
};
use rtk_proto::{ControlPayload, Payload, UseEffect, UseRequest};
use rtk_secrets::policy::Parameter;
use rtk_types::{DeviceId, EffectClass, Outcome, PrincipalId, SecretHandleId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The parameters the gate adds to a use after its request was committed: digests of what the
/// custodian checks beside them.
const ADDED: [&str; 2] = ["content_sha256", "reservation_sha256"];

/// A right a member needs in the secret's space.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Needed {
    Use,
    Share,
}

/// The authority of the secret's space as its latest signed page shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Authority {
    grants: UseGrants,
    stops: BTreeMap<AndonScope, Andon>,
    members: BTreeMap<DeviceId, (PrincipalId, VerifyingKey)>,
    /// When rights may first have changed after the grants were signed.
    changed: Option<Timestamp>,
}

impl Authority {
    /// Read a verified page's evidence for `space`. Anything it commits to that the gate does not
    /// show, or shows differently, refuses: it may be the stop.
    pub(crate) fn read(space: SpaceId, head: &CustodyHead, shown: Openings) -> Result<Self> {
        let anchor = &head.anchor.statement;
        let (_, key) = head
            .members
            .get(&anchor.issuer)
            .ok_or_else(|| Error::new(Outcome::PolicyInputStale, "grants of a former member"))?;
        head.anchor
            .verify(key)
            .map_err(|_| Error::new(Outcome::SignatureInvalid, "grants signature"))?;
        if anchor.space != space
            || shown.grants.digest().map_err(|_| Outcome::Malformed)? != anchor.grants
        {
            return Err(Error::new(Outcome::SignatureInvalid, "grants opening"));
        }
        let mut authority = Self {
            stops: shown.grants.stops.clone(),
            grants: shown.grants,
            members: head.members.clone(),
            changed: None,
        };
        for mark in &head.controls {
            if mark.header.statement.space != space {
                return Err(Error::new(
                    Outcome::SignatureInvalid,
                    "control of another space",
                ));
            }
            let padded = shown.controls.get(&mark.seq).ok_or_else(|| {
                Error::new(
                    Outcome::PolicyInputStale,
                    "the gate cannot show a control that may be a stop",
                )
            })?;
            let body = mark
                .open(padded)
                .map_err(|outcome| Error::new(outcome, "control opening"))?;
            let Payload::Control(ControlPayload::Domain { name, body }) = body.payload else {
                continue;
            };
            if changes_authority(&name) {
                authority.changed.get_or_insert(mark.at);
            }
            if name != ANDON_CONTROL && name != LEGACY_ANDON_CONTROL {
                continue;
            }
            let Ok((scope, control, state)) = change(&name, &body) else {
                continue;
            };
            // Who gained the right to stop since the grants is not known here, and a stop that
            // counts too much is lifted by the next grants. Only a known holder lifts one.
            let holder = holds(&authority.grants.operators, mark.sender, mark.at);
            if holder || authority.changed.is_some() && state.engaged() {
                let stop = authority.stops.entry(scope).or_default();
                stop.update(control, state);
                if !stop.engaged() {
                    authority.stops.remove(&scope);
                }
            }
        }
        Ok(authority)
    }

    fn device(&self, device: DeviceId) -> Option<&(PrincipalId, VerifyingKey)> {
        self.members.get(&device)
    }

    /// Whether `caller` holds the right now and nothing stops its work.
    fn admits(&self, needed: Needed, caller: PrincipalId, now: Timestamp) -> Result<()> {
        let rights = match needed {
            Needed::Use => &self.grants.users,
            Needed::Share => &self.grants.sharers,
        };
        if !holds(rights, caller, now)
            || !self
                .members
                .values()
                .any(|(principal, _)| *principal == caller)
        {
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

    /// The approvals an attempt consumed, where the space asks for them before an external effect.
    fn approved(&self, proof: &AttemptProof, space: SpaceId, caller: PrincipalId) -> Result<()> {
        let record = &proof.event.record().statement;
        if !self.grants.approvals_on_e3 || record.effect_class != EffectClass::E3 {
            return Ok(());
        }
        let missing = || Error::new(Outcome::PolicyDenied, "the approvals the space asks for");
        // Judged at the commit point: what expired after it was still given (§6.9).
        let at = record.time;
        let candidates: Vec<_> = proof
            .approvals
            .iter()
            .filter_map(|approval| {
                let principal = approval.statement.approver_principal;
                self.members
                    .values()
                    .find(|(member, key)| *member == principal && approval.verify(key).is_ok())
                    .map(|(_, key)| ApprovalCandidate {
                        approval: approval.clone(),
                        key: *key,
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
                            **member != caller && end.is_none_or(|end| at < end)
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

/// Whether the committed arguments of a `secret.use` are this very use: every form names the
/// handle and the use first. The parameters are compared where the request names them; a request
/// a confined tool sends is committed by its digest, which only its session can rebuild.
fn commits_to(args: &[u8], request: &UseRequest) -> bool {
    type Typed = (SecretHandleId, String, ParamMap);
    type Mounted = (SecretHandleId, String, Option<ParamMap>, Option<[u8; 32]>);
    let (handle, name, committed) =
        if let Ok((handle, name, params)) = rtk_codec::from_slice::<Typed>(args) {
            (handle, name, Some(params))
        } else if let Ok((handle, name, params, _)) = rtk_codec::from_slice::<Mounted>(args) {
            (handle, name, params)
        } else {
            return false;
        };
    if handle != request.handle || name != request.use_name {
        return false;
    }
    let Some(committed) = committed else {
        return true;
    };
    if committed.contains_key("request_sha256") {
        return true;
    }
    let Ok(used) = rtk_codec::from_slice::<ParamMap>(&request.parameters) else {
        return false;
    };
    let plain = |params: &ParamMap| -> BTreeMap<String, Parameter> {
        params
            .iter()
            .filter(|(name, _)| !ADDED.contains(&name.as_str()))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    };
    plain(&committed) == plain(&used)
}

impl Custodian {
    /// The proven authority of the secret's space, or `None` where no sequencer is pinned. One that
    /// changed longer ago than the secret's revocation bound without new grants is too old.
    fn authority_of<'a>(
        &self,
        record: &'a HandleRecord,
        now: Timestamp,
    ) -> Result<Option<&'a Authority>> {
        if self.feed_key()?.is_none() {
            return Ok(None);
        }
        let authority = record
            .feed
            .as_ref()
            .and_then(crate::feed::Progress::authority)
            .ok_or_else(|| {
                Error::new(
                    Outcome::PolicyInputStale,
                    "the space's signed grants and stops are not known here",
                )
            })?;
        if let Some(changed) = authority.changed {
            rtk_secrets::budget::check_freshness(
                changed,
                now,
                record.bundle.policy.revocation_freshness,
            )?;
        }
        Ok(Some(authority))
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
        match self.authority_of(record, now)? {
            Some(authority) => authority.admits(needed, caller, now),
            None => Ok(()),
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
        } = &request.effect
        else {
            return Ok(false);
        };
        let Some(authority) = self.authority_of(record, now)? else {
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
            home
        };
        let external = proof
            .verify(&sequencer, key)
            .map_err(|outcome| Error::new(outcome, "attempt evidence"))?;
        let same_class = matches!(
            (class, attempt.effect_class),
            (rtk_proto::ExternalClass::E2, EffectClass::E2)
                | (rtk_proto::ExternalClass::E3, EffectClass::E3)
        );
        if *principal != caller
            || attempt.attempt_id != *attempt_id
            || attempt.request_id != request.request_id
            || !same_class
            || external != ext_key.0
            || proof.opening.op == "secret.use" && !commits_to(&proof.opening.args, request)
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
            authority.approved(proof, proof.space, caller)?;
        }
        Ok(true)
    }
}
