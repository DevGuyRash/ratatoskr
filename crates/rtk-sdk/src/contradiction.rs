//! What stops this device's work in a space, whose evidence says so, and what a human
//! acknowledges about it (§4.6, §7.7, §19, §20.1).
//!
//! * **Whose evidence conflicts.** [`fork`] names the party only where a signature of its own
//!   shows it: two items the broker signed for one position, two checkpoints one device signed
//!   that cannot both be true, or a commit a member signed that breaks the space's rules. Two
//!   honest members can hold different views when a third misled one of them, a missing message
//!   can be the broker's doing or its sender's, and a device that missed a control may be the one
//!   that is behind. Those stop the space as well, and name nobody.
//! * **What the response is.** For a member, a new space without it ([`crate::reinitialize`]);
//!   for the broker, a new sequencer (§18.4). Only what both sides agreed on before the fork
//!   counts.
//! * **What an acknowledgment does.** It records that the human knows. A contradicted space stays
//!   stopped, and a request whose evidence has a gap is not run again. Only a broker's lost
//!   record is different: this device holds everything it would send through that broker until
//!   its human takes the loss as it is, or the broker has the record again.
use crate::ceremony::{CeremonyLabel, ContradictionDecision, EvidenceGapDecision, TypedDecision};
use crate::endpoint::{Ctx, Endpoint};
use crate::store::{Tx, kind};
use crate::{Result, SdkError, SpaceState, space};
use rtk_kt::{ForkResponse, VerificationState};
use rtk_proto::{CeremonyConfirmation, Signed, SignedAnnotation, SignedHeader};
use rtk_types::{Outcome, PrincipalId, ProposalId, RequestId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

/// A member's commit this device rejected, by space: the first one.
const REJECTED: &str = "rejected-commit";
/// When the human acknowledged a contradiction, by space.
const CONTRADICTION_SEEN: &str = "contradiction-acknowledged";
/// When the human acknowledged a request's evidence gap, by space and request.
const GAP_SEEN: &str = "evidence-gap-acknowledged";
/// Where a broker's record was found older than this device's own: by space, and under the empty
/// key for the broker's record of this device itself.
const REGRESSION: &str = "broker-regression";

/// Whose conflicting evidence contradicted a space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fork {
    /// The kind of evidence, by the name it was recorded under.
    pub kind: String,
    /// What §7.7 has members do about the party it names; nothing when it names none.
    pub response: Option<ForkResponse>,
    /// The digest of the evidence.
    pub evidence: [u8; 32],
}
#[derive(Clone, Serialize, Deserialize)]
struct Rejected {
    annotation: SignedAnnotation,
    header: SignedHeader,
    member: PrincipalId,
}

/// A commit of `space` was rejected. It is kept as evidence against its sender when the sender's
/// own signature is on it and `error` is a verdict on what it does, not on whether this device
/// could read it.
pub(crate) fn reject_commit(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    (annotation, header): (&SignedAnnotation, &SignedHeader),
    authenticated: bool,
    error: &SdkError,
) -> Result<()> {
    // One that missed a control may be judging without what the commit rests on.
    if crate::newcomer::misses_any(ctx.tx, space)? {
        return space::contradict_with(ctx, space, "missing-control");
    }
    let judged = authenticated
        || matches!(
            error,
            SdkError::Mls(
                rtk_mls::Error::MembershipLock
                    | rtk_mls::Error::PolicyChanged
                    | rtk_mls::Error::JoinConsent
                    | rtk_mls::Error::KeyPackageLifetime
            )
        );
    // A device that missed a control would reject what the members rightly accepted, and one whose
    // state no second holder confirmed could be the one that is wrong.
    let behind = crate::newcomer::misses_any(ctx.tx, space)?;
    if judged
        && !behind
        && crate::newcomer::confirmation(ctx, space)? == crate::StateConfirmation::Confirmed
        && !ctx.tx.exists(REJECTED, space.as_bytes())?
        && let Some(member) = space::roster(ctx, space)?
            .into_iter()
            .find(|member| member.device == header.statement.sender_device)
        && header.verify(&member.device_key).is_ok()
    {
        ctx.tx.put(
            REJECTED,
            space.as_bytes(),
            &Rejected {
                annotation: annotation.clone(),
                header: header.clone(),
                member: member.principal,
            },
        )?;
    }
    let reason = if behind {
        "missing-control"
    } else {
        "invalid-commit"
    };
    space::contradict_with(ctx, space, reason)
}
/// The latest reason `space` was contradicted for.
fn recorded(tx: &Tx<'_>, space: SpaceId) -> Result<Option<String>> {
    Ok(tx
        .scan::<String>(kind::CONTRADICTION, space.as_bytes())?
        .pop()
        .map(|(_, reason)| reason))
}
/// The evidence that contradicted `space`, if it is contradicted.
pub(crate) fn fork(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Option<Fork>> {
    if space::load(ctx.tx, space)?.state != SpaceState::Contradicted {
        return Ok(None);
    }
    // What the broker itself signed comes first: on a broker that equivocated no other response
    // would hold.
    let pairs = ctx.tx.scan_after::<(SignedAnnotation, SignedAnnotation)>(
        kind::EQUIVOCATION,
        space.as_bytes(),
        None,
        1,
    )?;
    if let Some((_, (left, right))) = pairs.first() {
        let evidence =
            rtk_kt::ContradictionEvidence::broker_sequences(left, right, &ctx.inner.trust.broker)
                .map_err(|_| crate::store::corrupt("sequence conflict"))?;
        return Ok(Some(Fork {
            kind: "broker-signed-sequence-conflict".into(),
            response: Some(evidence.response()?),
            evidence: evidence.digest()?,
        }));
    }
    let misdated = ctx
        .tx
        .get::<(SignedAnnotation, SignedAnnotation)>(crate::receive::MISDATED, space.as_bytes())?;
    if let Some((earlier, later)) = misdated {
        let broker = ctx.inner.trust.broker;
        let [earlier, later] = [&earlier, &later].map(|signed| signed.verify(&broker));
        let (Ok(earlier), Ok(later)) = (earlier, later) else {
            return Err(crate::store::corrupt("misdated item"));
        };
        return Ok(Some(Fork {
            kind: "broker-signed-time-regression".into(),
            response: Some(ForkResponse::BrokerSuccession {
                broker,
                generation: later.generation,
                checkpoint: earlier.seq,
            }),
            evidence: rtk_proto::tagged_digest("ratatoskr.sdk.misdated-item", &(earlier, later))?,
        }));
    }
    if let Some(rejected) = ctx.tx.get::<Rejected>(REJECTED, space.as_bytes())? {
        let at = rejected.annotation.statement.seq;
        return Ok(Some(Fork {
            kind: "invalid-commit".into(),
            response: Some(ForkResponse::MemberReinitialize {
                member: rejected.member,
                checkpoint: Seq(at.0.saturating_sub(1)),
            }),
            evidence: rtk_proto::tagged_digest(
                "ratatoskr.sdk.rejected-commit",
                &(&rejected.annotation, &rejected.header),
            )?,
        }));
    }
    if let VerificationState::Contradicted { evidence } = crate::verification::state(ctx, space)? {
        return Ok(Some(Fork {
            kind: "authenticated-peer-comparison".into(),
            response: evidence.response().ok(),
            evidence: evidence.digest()?,
        }));
    }
    let kind = recorded(ctx.tx, space)?.unwrap_or_else(|| "unrecorded".into());
    let evidence = rtk_proto::tagged_digest("ratatoskr.sdk.contradiction", &(space, &kind))?;
    Ok(Some(Fork {
        kind,
        response: None,
        evidence,
    }))
}

/// A record of the broker older than what this device holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Regression {
    /// The space whose log is short, or `None` for the broker's record of this device.
    pub space: Option<SpaceId>,
    /// How far this device got: a position of the space, or its own state generation.
    pub held: u64,
    /// How far the broker's record goes.
    pub broker: u64,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Regressed {
    of: Regression,
    acknowledged: Option<Timestamp>,
}
fn regression_key(space: Option<SpaceId>) -> Vec<u8> {
    space.map_or_else(Vec::new, |space| space.as_bytes().to_vec())
}
/// Whether work through the broker is held: a regression nobody acknowledged is left.
pub(crate) fn held(tx: &Tx<'_>) -> Result<bool> {
    Ok(tx
        .scan::<Regressed>(REGRESSION, &[])?
        .iter()
        .any(|(_, regressed)| regressed.acknowledged.is_none()))
}
/// The broker's record is older than this device's own. Whether that holds this device's work: it
/// does until its human acknowledges the loss, and again when still more is missing.
pub(crate) fn regressed(ctx: &Ctx<'_>, of: Regression) -> Result<bool> {
    let key = regression_key(of.space);
    let known = ctx.tx.get::<Regressed>(REGRESSION, &key)?;
    if known.is_some_and(|known| known.acknowledged.is_some() && of.broker >= known.of.broker) {
        return Ok(false);
    }
    ctx.tx.put(
        REGRESSION,
        &key,
        &Regressed {
            of,
            acknowledged: None,
        },
    )?;
    Ok(true)
}
/// The broker's record reaches as far as this device's again.
pub(crate) fn caught_up(ctx: &Ctx<'_>, space: Option<SpaceId>) -> Result<()> {
    ctx.tx.delete(REGRESSION, &regression_key(space))
}

/// What a human can be asked to acknowledge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acknowledge {
    /// That a space is contradicted.
    Contradiction(SpaceId),
    /// That a request's evidence has a gap.
    EvidenceGap(SpaceId, RequestId),
    /// That the broker lost part of a space's record, or of its record of this device.
    Regression(Option<SpaceId>),
}
/// What stands in the way of work in a space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trouble {
    /// The contradiction, and when its human acknowledged it.
    pub contradiction: Option<(Fork, Option<Timestamp>)>,
    /// What the broker lost, and when that was acknowledged.
    pub regressions: Vec<(Regression, Option<Timestamp>)>,
    /// Requests that are `outcome-unknown: evidence-gap`, and when that was acknowledged.
    pub evidence_gaps: Vec<(RequestId, Option<Timestamp>)>,
}
fn gap_key(space: SpaceId, request: RequestId) -> Vec<u8> {
    [space.as_bytes().as_slice(), request.as_bytes()].concat()
}
/// The decision about `what`, from what this device holds now.
fn decision(ctx: &mut Ctx<'_>, what: Acknowledge) -> Result<TypedDecision> {
    Ok(match what {
        Acknowledge::Contradiction(space) => {
            let fork = fork(ctx, space)?.ok_or(Outcome::NotFound)?;
            TypedDecision::AcknowledgeContradiction(ContradictionDecision {
                space,
                evidence: fork.kind,
            })
        }
        Acknowledge::EvidenceGap(space, request) => {
            if !crate::effect::unknown(ctx)?.contains(&(space, request, true)) {
                return Err(Outcome::NotFound.into());
            }
            TypedDecision::AcknowledgeEvidenceGap(EvidenceGapDecision { space, request })
        }
        Acknowledge::Regression(space) => TypedDecision::AcknowledgeRegression(
            ctx.tx
                .get::<Regressed>(REGRESSION, &regression_key(space))?
                .filter(|regressed| regressed.acknowledged.is_none())
                .ok_or(Outcome::NotFound)?
                .of,
        ),
    })
}
fn separation(ctx: &Ctx<'_>, space: Option<SpaceId>) -> Result<crate::Separation> {
    // The broker's record of this device concerns every space it is in.
    let spaces = match space {
        Some(space) => vec![space::load(ctx.tx, space)?],
        None => space::all(ctx.tx)?,
    };
    Ok(spaces
        .iter()
        .map(|record| space::separation_for(&record.policy))
        .find(|separation| *separation == crate::Separation::Required)
        .unwrap_or(crate::Separation::Labeled))
}

impl Endpoint {
    /// What stands in the way of work in `space`, and what its human knows of it.
    pub async fn trouble(&self, space: SpaceId) -> Result<Trouble> {
        self.run(move |ctx| {
            let contradiction = match fork(ctx, space)? {
                Some(fork) => Some((fork, ctx.tx.get(CONTRADICTION_SEEN, space.as_bytes())?)),
                None => None,
            };
            let mut regressions = Vec::new();
            for key in [Some(space), None] {
                if let Some(regressed) =
                    ctx.tx.get::<Regressed>(REGRESSION, &regression_key(key))?
                {
                    regressions.push((regressed.of, regressed.acknowledged));
                }
            }
            let mut evidence_gaps = Vec::new();
            for (of, request, gap) in crate::effect::unknown(ctx)? {
                if of == space && gap {
                    evidence_gaps.push((request, ctx.tx.get(GAP_SEEN, &gap_key(space, request))?));
                }
            }
            Ok(Trouble {
                contradiction,
                regressions,
                evidence_gaps,
            })
        })
        .await
    }
    /// The party the evidence held here names and the last position before the fork (§7.7).
    pub async fn fork_response(&self, space: SpaceId) -> Result<ForkResponse> {
        self.run(move |ctx| {
            fork(ctx, space)?
                .and_then(|fork| fork.response)
                .ok_or(SdkError::Outcome(Outcome::PolicyDenied))
        })
        .await
    }
    /// Propose an acknowledgment to this endpoint's human (§20.1 CER-7).
    pub async fn propose_acknowledgment(&self, what: Acknowledge) -> Result<ProposalId> {
        self.run_changed(move |ctx| {
            let decision = decision(ctx, what)?;
            let window = ctx.operational()?.airlock_window;
            match crate::ceremony::require(ctx, decision, window)? {
                SdkError::CeremonyRequired(proposal) => Ok(proposal),
                error => Err(error),
            }
        })
        .await
    }
    /// Complete a decision about recovering a space: an acknowledgment, or this member's
    /// agreement to go on in a new one. What it is about has to stand as it was shown.
    pub async fn confirm_recovery(
        &self,
        proposal: ProposalId,
        confirmation: Signed<CeremonyConfirmation>,
    ) -> Result<CeremonyLabel> {
        let (label, held) = self
            .run_changed(move |ctx| {
                let pending = crate::ceremony::pending(ctx.tx, proposal)?
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                let shown = crate::ceremony::decision(&pending)?;
                let (what, separation) = match &shown {
                    TypedDecision::AcknowledgeContradiction(d) => (
                        Some(Acknowledge::Contradiction(d.space)),
                        separation(ctx, Some(d.space))?,
                    ),
                    TypedDecision::AcknowledgeEvidenceGap(d) => (
                        Some(Acknowledge::EvidenceGap(d.space, d.request)),
                        separation(ctx, Some(d.space))?,
                    ),
                    TypedDecision::AcknowledgeRegression(d) => (
                        Some(Acknowledge::Regression(d.space)),
                        separation(ctx, d.space)?,
                    ),
                    TypedDecision::Reinitialize(_) => (None, crate::Separation::Required),
                    _ => return Err(Outcome::PolicyDenied.into()),
                };
                let label =
                    crate::ceremony::complete_own(ctx, &pending, &confirmation, separation)?;
                if let Some(what) = what
                    && decision(ctx, what)? != shown
                {
                    return Err(Outcome::PolicyInputStale.into());
                }
                match shown {
                    TypedDecision::AcknowledgeContradiction(d) => {
                        ctx.tx
                            .put(CONTRADICTION_SEEN, d.space.as_bytes(), &ctx.now)?;
                    }
                    TypedDecision::AcknowledgeEvidenceGap(d) => {
                        ctx.tx
                            .put(GAP_SEEN, &gap_key(d.space, d.request), &ctx.now)?;
                    }
                    TypedDecision::AcknowledgeRegression(of) => ctx.tx.put(
                        REGRESSION,
                        &regression_key(of.space),
                        &Regressed {
                            of,
                            acknowledged: Some(ctx.now),
                        },
                    )?,
                    TypedDecision::Reinitialize(decision) => {
                        crate::reinitialize::agree(ctx, decision, pending.expiry)?;
                    }
                    _ => return Err(Outcome::PolicyDenied.into()),
                }
                ctx.tx.delete(kind::PROPOSAL, proposal.as_bytes())?;
                Ok((label, held(ctx.tx)?))
            })
            .await?;
        self.set_regressed(held);
        Ok(label)
    }
}
