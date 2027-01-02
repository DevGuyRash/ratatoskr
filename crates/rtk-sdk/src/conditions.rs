//! The conditions of the assurance catalog as this endpoint finds them (§3.2, §3.9). Every value
//! names what was looked at and how old it is. What nobody can see stays without a value, and
//! `rtk_labels::basis` says why.
use crate::Result;
use crate::endpoint::Ctx;
use crate::space::{SpaceKind, SpaceRecord};
use rtk_custodian::assurance::{CustodyCondition, CustodyFact};
use rtk_labels::basis::{self, Basis};
use rtk_labels::guarantees::Observations;
use rtk_proto::{Receipt, ReceiptKind, Signed};
use rtk_types::{ControllerSeparation, Discoverability, EnforcementClass, Param};
use std::collections::BTreeMap;

/// What a custodian answered for one diagnostic read (§3.9). Nothing keeps it between reads.
#[derive(Clone, Debug, Default)]
pub struct CustodyObservations {
    /// Whether the rollback anchor meets its bound. `None` when no custodian answered.
    pub v_quorum: Option<bool>,
    pub facts: Vec<CustodyFact>,
}

fn custody(facts: &mut Observations, now: rtk_types::Timestamp, observed: &CustodyObservations) {
    use CustodyCondition::*;
    if let Some(holds) = observed.v_quorum {
        facts.record_v_quorum(holds);
        let seen = Basis::now(if holds {
            "the custodian counts an independent quorum or a hardware counter"
        } else {
            "the custodian has one verifier run by the operator and no hardware counter"
        });
        for condition in rtk_labels::guarantees::VERIFIER_CONDITIONS {
            facts.observe(condition, holds, seen.clone());
        }
        facts.observe_bound(Param::VQuorum, holds, seen);
    }
    for fact in &observed.facts {
        let mut seen = fact.at.map_or_else(
            || Basis::now(&fact.seen),
            |at| Basis::since(&fact.seen, at, now),
        );
        if let Some(limit) = fact.within {
            seen = seen.within(limit);
        }
        let name = match fact.condition {
            CustodianClass => basis::CUSTODIAN_CLASS,
            ClosedSet => basis::CLOSED_SET,
            AdapterReviewed => basis::ADAPTER_REVIEWED,
            ReflectionCurrent => basis::REFLECTION_CURRENT,
            TwinIndependent => basis::TWIN_INDEPENDENT,
            ComparedCovered => basis::COMPARED_COVERED,
            RevealAcknowledged => basis::REVEAL_ACKNOWLEDGED,
            PassportCurrent => basis::PASSPORT_CURRENT,
            DestinationMatches => basis::DESTINATION_MATCHES,
            ValueInside => {
                seen.observable = false;
                basis::VALUE_INSIDE
            }
            Bound(parameter) => {
                match fact.holds {
                    Some(holds) => facts.observe_bound(parameter, holds, seen),
                    None => facts.unknown_bound(parameter, seen),
                }
                continue;
            }
        };
        match fact.holds {
            Some(holds) => facts.observe(name, holds, seen),
            None => facts.unknown(name, seen),
        }
    }
    if observed.v_quorum.is_none() && observed.facts.is_empty() {
        let absent = Basis::now("no custodian answered on this machine");
        for name in rtk_labels::guarantees::VERIFIER_CONDITIONS
            .into_iter()
            .chain([
                basis::CUSTODIAN_CLASS,
                basis::CLOSED_SET,
                basis::ADAPTER_REVIEWED,
                basis::REFLECTION_CURRENT,
                basis::TWIN_INDEPENDENT,
                basis::COMPARED_COVERED,
                basis::REVEAL_ACKNOWLEDGED,
                basis::PASSPORT_CURRENT,
                basis::DESTINATION_MATCHES,
            ])
        {
            facts.unknown(name, absent.clone());
        }
        for parameter in [
            Param::VQuorum,
            Param::QL,
            Param::OrpMonitorCadence,
            Param::TwinGateReissue,
            Param::TwinComparisonCoverage,
        ] {
            facts.unknown_bound(parameter, absent.clone());
        }
    }
}

/// Everything beside the label's own inputs, which `security_answers::observe` reads.
pub(crate) fn add(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    labels: &rtk_labels::LabelInputs,
    marks: &crate::facts::Marks,
    facts: &mut Observations,
) -> Result<()> {
    custody(facts, ctx.now, &ctx.custody);
    settings(ctx, facts)?;
    membership(ctx, record, labels, marks, facts)?;
    let compared = crate::verification::state(ctx, record.space)?;
    comparison(facts, ctx.now, &compared);
    posture(ctx, facts)?;
    journals(ctx, facts)?;
    receipts(ctx, record, facts)?;
    credentials(ctx, facts)?;
    let published: Option<rtk_broker::SpacePolicy> = ctx
        .tx
        .get(crate::join::BROKER_POLICY, record.space.as_bytes())?;
    let chosen = record.policy.policy.discoverability;
    match published {
        None if chosen == Discoverability::Private => facts.observe(
            basis::LISTING_EXPLICIT,
            true,
            Basis::now("the space's policy lists it nowhere, and nothing was published"),
        ),
        None => facts.unknown(
            basis::LISTING_EXPLICIT,
            Basis::now("what the server was given for this space is not held here"),
        ),
        Some(published) => facts.observe(
            basis::LISTING_EXPLICIT,
            published.visibility == chosen,
            Basis::now(format!(
                "the server was given {:?}, the sealed policy says {chosen:?}",
                published.visibility
            )),
        ),
    }
    Ok(())
}

/// The bounds this endpoint is held to (§3.9). A measured age or a custodian's answer says more
/// than the setting and stays.
fn settings(ctx: &Ctx<'_>, facts: &mut Observations) -> Result<()> {
    use rtk_types::defaults::Value;
    let bounds = ctx.bounds()?;
    for (parameter, value) in [
        (
            Param::CapabilityTokenLifetime,
            Value::Duration(bounds.longest_token(false)),
        ),
        (
            Param::CapabilityTokenLifetimeSensitive,
            Value::Duration(bounds.longest_token(true)),
        ),
        (
            Param::ControllerObjectionWindow,
            Value::Duration(bounds.controller_objection_window()),
        ),
    ] {
        if !facts.parameters.contains_key(&parameter) {
            let (holds, seen) = basis::in_force(parameter, value);
            facts.observe_bound(parameter, holds, seen);
        }
    }
    Ok(())
}

fn membership(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    labels: &rtk_labels::LabelInputs,
    marks: &crate::facts::Marks,
    facts: &mut Observations,
) -> Result<()> {
    let (epoch, roster) = crate::space::shown_membership(ctx, record.space)?;
    let (mut ended, mut unsure) = (0_usize, 0_usize);
    for member in &roster {
        let Some(known) = crate::facts::load(ctx.tx, member.principal)? else {
            unsure += 1;
            continue;
        };
        match known
            .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?
            .device(member.device)
        {
            Some(device) => ended += usize::from(!device.is_active()),
            None => unsure += 1,
        }
    }
    let seen = format!(
        "epoch {epoch} is held here; of its {} devices {ended} ended and {unsure} are not known here",
        roster.len()
    );
    let freshness = ctx.bounds()?.revocation_feed_freshness();
    if let Some((_, at)) = marks.revocation {
        let fresh = at.is_fresh(ctx.now, freshness);
        let seen = Basis::since(seen, at, ctx.now).within(freshness);
        if ended > 0 || fresh && unsure == 0 {
            facts.observe(basis::GROUP_VALID, ended == 0, seen);
        } else {
            facts.unknown(basis::GROUP_VALID, seen);
        }
    } else if ended > 0 {
        facts.observe(basis::GROUP_VALID, false, Basis::now(seen));
    } else {
        facts.unknown(
            basis::GROUP_VALID,
            Basis::now("no list of revoked devices was read here yet"),
        );
    }
    if ended > 0 {
        facts.observe(
            basis::KEY_UNCOMPROMISED,
            false,
            Basis::now(format!(
                "{ended} devices of the current epoch were revoked or replaced"
            )),
        );
    }

    let unknown = labels
        .roster
        .iter()
        .filter(|member| member.admission.path == crate::label_state::MISSING_ADMISSION)
        .count();
    let total = labels.roster.len();
    if total > 0 && unknown == 0 {
        facts.observe(
            basis::ADMISSION_VALID,
            true,
            Basis::now(format!(
                "the checked admission of each of {total} devices is held here"
            )),
        );
    } else {
        facts.unknown(
            basis::ADMISSION_VALID,
            Basis::now(format!(
                "the admission of {unknown} of {total} devices is not held here"
            )),
        );
    }

    let me = ctx.principal()?;
    let others: std::collections::BTreeSet<_> = roster
        .iter()
        .map(|member| member.principal)
        .filter(|principal| *principal != me)
        .collect();
    let mut oldest = None;
    let mut missing = 0_usize;
    for author in &others {
        match crate::derivation::projection(ctx, record.space, *author)? {
            Some(held) => {
                oldest = Some(oldest.map_or(held.published_at, |at| held.published_at.min(at)));
            }
            None => missing += 1,
        }
    }
    let freshness = ctx.bounds()?.consent_freshness();
    if others.is_empty() {
        let seen = Basis::now("there is no other member whose consent would be needed");
        facts.observe(basis::CONSENT_FRESH, true, seen.clone());
        facts.observe_bound(Param::ConsentFreshness, true, seen);
    } else if missing > 0 {
        // Without one, nothing of that author leaves (§12.9): it is not known, and not fresh.
        let seen = Basis::now(format!(
            "{missing} of {} other members published none that is held here, so nothing of theirs is exported",
            others.len()
        ));
        facts.unknown(basis::CONSENT_FRESH, seen.clone());
        facts.unknown_bound(Param::ConsentFreshness, seen);
    } else if let Some(at) = oldest {
        let seen = Basis::since(
            format!("the oldest of {} members' projections", others.len()),
            at,
            ctx.now,
        )
        .within(freshness);
        let fresh = at.is_fresh(ctx.now, freshness);
        facts.observe(basis::CONSENT_FRESH, fresh, seen.clone());
        facts.observe_bound(Param::ConsentFreshness, fresh, seen);
    }
    Ok(())
}

/// Chains and checkpoints another member compared (§7.7).
fn comparison(
    facts: &mut Observations,
    now: rtk_types::Timestamp,
    state: &rtk_kt::VerificationState,
) {
    use rtk_kt::VerificationState::*;
    match state {
        Verified { at } => facts.observe(
            basis::LATER_MESSAGE,
            true,
            Basis::since("another holder's checkpoint agreed with this one", *at, now),
        ),
        Stale { last_verified } => {
            let seen = "no newer checkpoint arrived in the time this space allows";
            facts.observe(
                basis::LATER_MESSAGE,
                false,
                last_verified.map_or_else(
                    || Basis::now(seen),
                    |at| Basis::since(format!("{seen}; the last that agreed"), at, now),
                ),
            );
        }
        Contradicted { .. } => facts.observe(
            basis::LATER_MESSAGE,
            false,
            Basis::now("a checkpoint contradicts the history held here"),
        ),
        Unchecked => facts.unknown(
            basis::LATER_MESSAGE,
            Basis::now("no checkpoint of another holder was compared yet"),
        ),
    }
}

fn posture(ctx: &Ctx<'_>, facts: &mut Observations) -> Result<()> {
    let Some(posture) = crate::posture::current(
        ctx.tx,
        &ctx.inner.trust,
        (ctx.principal()?, ctx.inner.device),
        ctx.now,
    )?
    else {
        let why = Basis::now("the organization signed no current classes for this device");
        for name in [
            basis::CLASS_SUPPORTS,
            basis::CONTROLLER_SEPARATE,
            basis::CHANNEL_SEPARATE,
        ] {
            facts.unknown(name, why.clone());
        }
        return Ok(());
    };
    let member = &posture.declaration;
    let declared = |what: String| {
        let mut seen = Basis::since(
            format!("the organization's signed declaration says {what}"),
            posture.at,
            ctx.now,
        );
        let left = posture.expires.saturating_since(ctx.now);
        seen.bound = Some(format!(
            "valid for another {} min",
            left.as_millis() / 60_000
        ));
        seen
    };
    facts.observe(
        basis::CLASS_SUPPORTS,
        member.enforcement != EnforcementClass::X0,
        declared(format!("{:?}", member.enforcement)),
    );
    // A shell the agent can drive too is no separate channel (§20.1).
    let separate = member.controller_separation != ControllerSeparation::Cc3;
    for name in [basis::CONTROLLER_SEPARATE, basis::CHANNEL_SEPARATE] {
        facts.observe(
            name,
            separate,
            declared(format!("{:?}", member.controller_separation)),
        );
    }
    Ok(())
}

fn journals(ctx: &Ctx<'_>, facts: &mut Observations) -> Result<()> {
    let names = [
        basis::EVIDENCE_REACHABLE,
        basis::JOURNAL_DURABLE,
        basis::LEDGER_DURABLE,
    ];
    let limit = ctx.bounds()?.kt_max_staleness();
    let parameter = Param::DedupRetention;
    facts.unknown_bound(
        parameter,
        Basis::now("no signed server retention setting is held here"),
    );
    let Some(report) = crate::transparency::journal_report(ctx.tx, &ctx.inner.trust.broker)? else {
        for name in names {
            facts.unknown(
                name,
                Basis::now("the server's own report about its journals was not read here"),
            );
        }
        return Ok(());
    };
    if let Some(retention) = report.dedup_retention {
        let value = rtk_types::defaults::Value::Duration(retention);
        let seen = Basis::since(
            format!("the server signed a deduplication setting of {value}. Only its operator can check actual storage. External systems have separate contracts. The limit is {}", parameter.spec().bound),
            report.at,
            ctx.now,
        ).within(limit);
        if report.at.is_fresh(ctx.now, limit) {
            // Apply the same retry, redrive and skew bound as the server at startup.
            let holds = rtk_types::SecurityBounds::default()
                .set(parameter, value)
                .is_ok();
            facts.observe_bound(parameter, holds, seen);
        } else {
            facts.unknown_bound(parameter, seen);
        }
    }
    // The disclosure ledger is kept in the evidence journal (§7.10).
    for (name, which, seen) in [
        (names[0], "evidence", report.evidence),
        (names[1], "authority", report.authority),
        (names[2], "evidence", report.evidence),
    ] {
        let said = Basis::since(
            format!(
                "the server signed that its {which} journal is {} and {}, which only its operator can check",
                if seen.independent() {
                    "in an independent store"
                } else {
                    "beside its database"
                },
                if seen.reachable { "reachable" } else { "not reachable" },
            ),
            report.at,
            ctx.now,
        )
        .within(limit);
        if report.at.is_fresh(ctx.now, limit) {
            let whole = report.mode == rtk_broker::ServingMode::Serving;
            facts.observe(name, seen.independent() && seen.reachable && whole, said);
        } else {
            facts.unknown(name, said);
        }
    }
    Ok(())
}

fn receipts(ctx: &Ctx<'_>, record: &SpaceRecord, facts: &mut Observations) -> Result<()> {
    let held = ctx
        .tx
        .scan::<Signed<Receipt>>(crate::activation::RECEIPT_SEEN, record.space.as_bytes())?;
    let last = held
        .iter()
        .map(|(_, receipt)| receipt.statement.observed_at())
        .max();
    let Some(last) = last else {
        for name in [basis::ISSUER_ROLE, basis::VALIDATED_FIRST] {
            facts.unknown(
                name,
                Basis::now("no receipt for a message sent here is held"),
            );
        }
        return Ok(());
    };
    facts.observe(
        basis::ISSUER_ROLE,
        true,
        Basis::since(
            format!(
                "each of {} receipts held here was checked against its issuer's key and role; the newest",
                held.len()
            ),
            last,
            ctx.now,
        ),
    );
    let mut steps = BTreeMap::<_, (Option<_>, Option<_>)>::new();
    for (_, receipt) in &held {
        let receipt = &receipt.statement;
        let key = rtk_codec::to_vec(&(receipt.subject(), receipt.issuer()))?;
        let step = steps.entry(key).or_default();
        match receipt.kind() {
            ReceiptKind::Validated => step.0 = Some(receipt.observed_at()),
            ReceiptKind::DispatchAttempted => step.1 = Some(receipt.observed_at()),
            _ => {}
        }
    }
    let dispatched: Vec<_> = steps
        .values()
        .filter_map(|(validated, dispatched)| Some((*validated, (*dispatched)?)))
        .collect();
    let Some(last) = dispatched.iter().map(|(_, at)| *at).max() else {
        facts.unknown(
            basis::VALIDATED_FIRST,
            Basis::now("no recipient reported a dispatch in this space yet"),
        );
        return Ok(());
    };
    let early = dispatched
        .iter()
        .filter(|(validated, at)| validated.is_some_and(|validated| validated > *at))
        .count();
    let unreported = dispatched
        .iter()
        .filter(|(validated, _)| validated.is_none())
        .count();
    let seen = Basis::since(
        format!(
            "of {} dispatches recipients reported, {early} came before their validation and {unreported} have no report of one; the last",
            dispatched.len()
        ),
        last,
        ctx.now,
    );
    if early > 0 {
        facts.observe(basis::VALIDATED_FIRST, false, seen);
    } else if unreported > 0 {
        facts.unknown(basis::VALIDATED_FIRST, seen);
    } else {
        facts.observe(basis::VALIDATED_FIRST, true, seen);
    }
    Ok(())
}

fn credentials(ctx: &Ctx<'_>, facts: &mut Observations) -> Result<()> {
    let (controlled, total) = crate::monetary::controlled(ctx.tx)?;
    if total == 0 {
        facts.unknown(
            basis::CREDENTIAL_CONTROLLED,
            Basis::now("no cost budget is kept here"),
        );
    } else {
        facts.observe(
            basis::CREDENTIAL_CONTROLLED,
            controlled == total,
            Basis::now(format!(
                "{controlled} of {total} cost budgets here spend through a credential Ratatoskr holds"
            )),
        );
    }
    Ok(())
}

/// Whether the space is still between the same two people.
pub(crate) fn direct(facts: &mut Observations, record: &SpaceRecord) {
    let holds = matches!(record.policy.kind, SpaceKind::Direct { .. });
    let seen = Basis::now(if holds {
        "the authenticated policy locks it to two people"
    } else {
        "the authenticated policy is not that of a direct space"
    });
    facts.observe(basis::DIRECT, holds, seen);
}

impl crate::Endpoint {
    /// A diagnostic read with what the custodian observed for it. The shared endpoint retains
    /// nothing of it across calls or custodian restarts.
    pub fn with_custody(&self, custody: CustodyObservations) -> Self {
        self.observing(std::sync::Arc::new(custody))
    }
}
