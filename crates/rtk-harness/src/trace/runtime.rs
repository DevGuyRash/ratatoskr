//! Replay observations from running services (§15.4), without opening a store or network.
use super::{Error, LIMITS, TraceCheck, TraceFailure, TraceRecord, Wakes, trace_digest};
use rtk_delivery::{
    ClaimCoordinator, QuorumStatus, Register, Sequencer,
    trace::{Input, encode},
};
use rtk_types::{SpaceId, WakeLevel};
use std::collections::BTreeMap;

/// The ordered machine list comes from the scenario, independently of the sink.
/// A dropped tail, empty run or extra observation is a failure even when all remaining
/// decisions replay. Separate concurrent, independently scheduled scenarios by sink.
pub fn check_runtime_trace(
    records: &[TraceRecord],
    expected: &[&str],
) -> Result<TraceCheck, Error> {
    let mut wakes = BTreeMap::new();
    for (index, record) in records.iter().enumerate() {
        let fail = |kind| Error::Trace { index, kind };
        if expected.get(index).copied() != Some(record.machine.as_str()) {
            return Err(fail(TraceFailure::Machine));
        }
        if record.input.len() > LIMITS.max_size || record.decision.len() > LIMITS.max_size {
            return Err(fail(TraceFailure::Input));
        }
        if !record.digest_matches() {
            return Err(fail(TraceFailure::Digest));
        }
        let decision = replay(record, &mut wakes).map_err(|_| fail(TraceFailure::Input))?;
        if decision != record.decision {
            return Err(fail(TraceFailure::Decision));
        }
    }
    if records.is_empty() || records.len() != expected.len() {
        return Err(Error::Trace {
            index: records.len(),
            kind: TraceFailure::Missing,
        });
    }
    Ok(TraceCheck {
        records: records.len(),
        digest: trace_digest(records)?,
    })
}

fn replay(record: &TraceRecord, wakes: &mut BTreeMap<SpaceId, Wakes>) -> Result<Vec<u8>, Error> {
    let at = record.at;
    let bytes = &record.input;
    match record.machine.as_str() {
        "runtime.maximum" => {
            let (input, prices, mode) = rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
            return Ok(encode(&rtk_delivery::defensible_maximum(
                input, prices, mode,
            ))?);
        }
        "runtime.consent.private" => {
            type Consent = (
                Option<rtk_proto::ConsentManifest>,
                rtk_proto::ConsentAction,
                rtk_policy::ConsentWorld,
                rtk_proto::PrincipalKind,
                Option<rtk_policy::AgentConsentPolicy>,
                bool,
                bool,
            );
            let (manifest, action, world, kind, policy, withdrawn, own): Consent =
                rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
            return Ok(rtk_codec::to_vec(
                &rtk_policy::evaluate_private_consent(
                    at,
                    manifest.as_ref(),
                    action,
                    &world,
                    kind,
                    policy.as_ref(),
                )
                .after_withdrawal(withdrawn, own),
            )?);
        }
        rtk_bridges::trace::GATE
        | rtk_bridges::trace::CROSSING
        | rtk_bridges::trace::CHOICE
        | rtk_bridges::trace::START => {
            return Ok(rtk_bridges::trace::replay(record, LIMITS)?);
        }
        "runtime.bridge.live" => {
            let (removed, persisted, same, expires): (bool, bool, bool, rtk_types::Timestamp) =
                rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
            return Ok(rtk_codec::to_vec(&rtk_bridges::registration::live(
                removed, persisted, same, expires, at,
            ))?);
        }
        rtk_adapters::activation::WakeBatch::MACHINE => {
            let input: rtk_adapters::activation::WakeBatch =
                rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
            return Ok(rtk_codec::to_vec(&input.decide())?);
        }
        rtk_adapters::pty::Injection::MACHINE => {
            let input: rtk_adapters::pty::Injection =
                rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
            return Ok(rtk_codec::to_vec(&input.decide(at))?);
        }
        "runtime.activation" => {
            let input: rtk_adapters::activation::RecoveryInput =
                rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
            return Ok(rtk_codec::to_vec(&input.decide())?);
        }
        "runtime.authorize.claim" => {
            use rtk_broker::policy::{authorize, registry, rights::CLAIM};
            let (principal, space, held): (rtk_types::PrincipalId, SpaceId, bool) =
                rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
            let mut granted = std::collections::BTreeSet::new();
            if held {
                granted.insert(rtk_policy::Right::new(CLAIM)?);
            }
            let result = authorize(&registry(), principal, &granted, CLAIM, space, None, at);
            return Ok(rtk_codec::to_vec(
                &result.as_ref().map_err(rtk_types::HasOutcome::outcome),
            )?);
        }
        rtk_sdk::controller_trace::MACHINE => {
            return rtk_sdk::controller_trace::replay(bytes, LIMITS, at)
                .map_err(|_| Error::Malformed);
        }
        rtk_authority::CONTROLLER_MACHINE => {
            return rtk_authority::replay_controllers(bytes, LIMITS, at, |entries, context, at| {
                rtk_sdk::replay_authority(entries, context, at).map_err(|error| {
                    rtk_authority::Error::Refused(rtk_types::HasOutcome::outcome(&error))
                })
            })
            .map_err(|_| Error::Malformed);
        }
        rtk_broker::identity_trace::MACHINE => {
            return Ok(rtk_broker::identity_trace::replay(bytes, LIMITS, at)?);
        }
        rtk_custodian::spend_register::MACHINE => {
            return rtk_custodian::spend_register::replay(bytes, LIMITS)
                .map_err(|_| Error::Malformed);
        }
        rtk_secrets::trace::MACHINE => {
            return Ok(rtk_secrets::trace::replay(bytes, LIMITS, at)?);
        }
        "runtime.burn" => {
            use rtk_retention::policy::{Envelope, TriggerFacts};
            type BurnInput = (
                rtk_retention::copy::RecipientCopy,
                rtk_types::MessageRef,
                Envelope,
                rtk_proto::HeaderBurnClass,
                Option<(rtk_types::BurnTrigger, rtk_types::Timestamp)>,
                bool,
            );
            let (mut copy, message, envelope, class, event, deliver): BurnInput =
                rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
            let facts = event.map_or_else(TriggerFacts::default, |(trigger, at)| {
                TriggerFacts::sequenced(message, trigger, at, envelope.generation)
            });
            let decision = if deliver {
                copy.deliver(&envelope, &class, at, facts)?
            } else {
                copy.evaluate(&envelope, &class, at, facts)?
            };
            return Ok(rtk_codec::to_vec(&(copy, decision))?);
        }
        "runtime.wake.start" => {
            let i: rtk_broker::wake_trace::Start =
                rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
            let space = i.space;
            let (budgets, coalescer, cycles) = i.restore();
            wakes.insert(
                space,
                Wakes {
                    budgets,
                    coalescer,
                    cycles,
                },
            );
            return Ok(rtk_codec::to_vec(&())?);
        }
        "runtime.wake" => {
            let i: rtk_broker::wake_trace::Grant =
                rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
            let w = wakes.get_mut(&i.space).ok_or(Error::Malformed)?;
            w.cycles.attempt(at, i.sender, i.recipient);
            let grant = rtk_wake::grant_wake(rtk_wake::WakeGrantInput {
                now: at,
                sender: i.sender,
                recipient: i.recipient,
                request: &i.request,
                rights: &i.rights,
                consent_ceiling: i.consent,
                quiet_hours_ceiling: i.quiet,
                budgets: &mut w.budgets,
                coalescer: &mut w.coalescer,
                group: Some(i.space),
                role: None,
                message_seq: Some(i.seq),
                cycles: &w.cycles,
            })?;
            if grant.granted != WakeLevel::None {
                let _ = w.cycles.record_edge(at, i.sender, i.recipient);
            }
            return Ok(rtk_codec::to_vec(&grant)?);
        }
        "webhook.egress.authorize" => {
            use rtk_delivery::{AuthorizationDecision, EgressAuthorization, authorize_egress};
            let (
                registration,
                approval,
                per_principal_burn,
                author_consent,
                authority,
                budget,
                burn,
                network,
            ) = rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
            let decision = authorize_egress(&EgressAuthorization {
                registration,
                approval,
                per_principal_burn,
                author_consent,
                authority,
                budget,
                burn,
                network,
            });
            let encoded = match decision {
                AuthorizationDecision::Authorized => ("authorized", None),
                AuthorizationDecision::Deferred(o) => ("deferred", Some(o)),
                AuthorizationDecision::Rejected(o) => ("rejected", Some(o)),
            };
            return Ok(rtk_codec::to_vec(&encoded)?);
        }
        _ => {}
    }
    let input: Input = rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
    if input.machine() != record.machine {
        return Err(Error::Malformed);
    }
    Ok(match input {
        input @ (Input::Settle { .. } | Input::Reconcile { .. }) => {
            input.settled(at).ok_or(Error::Malformed)??
        }
        Input::Sequence {
            space,
            generation,
            holder,
            next,
            config,
            rows,
            request,
        } => {
            let mut machine =
                Sequencer::from_stored(space, generation, holder, next, config, rows)?;
            machine.set_quorum(QuorumStatus::Established);
            encode(&machine.accept(at, request))?
        }
        Input::Acquire {
            request,
            last,
            previous,
            eligible,
            declined,
            holder,
            lease,
        } => {
            let mut machine =
                ClaimCoordinator::from_stored(request, last, previous, eligible, declined)?;
            machine.set_quorum(QuorumStatus::Established);
            encode(&machine.acquire(holder, at, lease))?
        }
        Input::Reserve {
            mut ledger,
            attempt,
            effect,
            maximum,
        } => encode(&ledger.reserve(attempt, effect, maximum, Ok(()), at))?,
        Input::ReserveTree {
            mut ledger,
            attempt,
            effect,
            maximum,
            path,
        } => encode(&ledger.reserve(
            attempt,
            effect,
            maximum,
            rtk_delivery::BudgetSlot::admit(&path),
            at,
        ))?,
        Input::Register(writes) => {
            let mut register = Register::new("");
            for (seq, burned) in writes {
                register.write(seq, Vec::new(), None)?;
                if burned {
                    register.burn(seq)?;
                }
            }
            encode(&Ok(register.current().map(|v| v.seq)))?
        }
        Input::Retry {
            policy,
            failures,
            started,
            samples,
        } => {
            let mut draws = samples.into_iter();
            // Exhausting the recording is an input failure even if the recorded
            // decision happens to match the machine's missing-sample error.
            let mut missing = false;
            let result = rtk_delivery::retry_with_samples(policy, failures, at, started, || {
                let draw = draws.next();
                missing |= draw.is_none();
                draw
            });
            if missing || draws.next().is_some() {
                return Err(Error::Malformed);
            }
            encode(&result)?
        }
    })
}
