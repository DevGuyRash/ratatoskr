//! Token lifetime, revocation and dispatch boundaries (PRD §4.7, §4.10, §12.1).
use super::*;
use rtk_env::{Clock, ManualClock};
use rtk_policy::{
    AuthorityConjunct, AuthorityInput, Boundary, CapabilityClaims, CapabilityIssuer, ConsentResult,
    OperationRegistry, OperationRequest, PolicyError, Right, effective_authority,
    verify_capability,
};

pub(super) fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    holder: &SigningKey,
    now: Timestamp,
) -> Result<(), Error> {
    privacy(results, rng, holder, now)?;
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    (rng as &mut dyn rtk_crypto::Rng).fill_bytes(seed.as_mut());
    let issuer = CapabilityIssuer::from_bytes(&seed);
    let root = issuer.root()?;
    let holder = holder.verifying_key().to_bytes();
    let registry = OperationRegistry::core();
    let mut send = OperationRequest::new("send", vec![]);
    send.target = Some(p(2));
    let slow = ManualClock::new(now);
    let deadline = now.saturating_add(DurationMs::from_mins(5));
    let fast = ManualClock::new(deadline.saturating_add(DurationMs::from_millis(1)));
    let claims = CapabilityClaims::new(
        "issuer",
        "endpoint",
        holder,
        [Right::new("send")?],
        now,
        deadline,
    );
    let token = issuer.mint(&registry, now, &claims, rng)?;
    let verify = |time, head, revoked: &[Vec<u8>]| {
        verify_capability(
            &registry, &token, root, time, &send, "endpoint", holder, revoked, head,
        )
    };
    let snapshot = verify(slow.now(), now, &[])?;
    let input = AuthorityInput {
        registry: &registry,
        principal: p(1),
        operation: &send,
        role_rights: &BTreeSet::new(),
        grants: &[],
        token: Some(&snapshot),
        inherited: &Default::default(),
        restrictions: &Default::default(),
        member: Some(&Default::default()),
        space_minimums: None,
        consent: Some(&ConsentResult::Allow { ceiling: None }),
        revoked: false,
        boundary: Boundary::Dispatch,
        now: slow.now(),
    };
    let race = results.entry("H-RACE-3").or_default();
    // In a sequenced space, applying the edit and deciding dispatch are each atomic.
    // Run both orders with the work already queued under v1. A token by itself cannot
    // show the loss of a role, so also exercise the mandatory restriction on old work.
    let editor = SigningKey::generate(rng, KeyClass::Controller);
    let role = |version, rights| {
        rtk_policy::RoleDocument::unsigned(
            "writer",
            version,
            rights,
            BTreeSet::new(),
            Some(space()),
            Generation(1),
            Some(p(3)),
            "change posting rights",
        )?
        .sign(&editor)
    };
    let initial = role(1, [Right::new("send")?].into())?;
    let tightened = role(2, BTreeSet::new())?;
    let editors = [Right::new("role:edit")?].into();
    for edit_first in [false, true] {
        let mut current = initial.clone();
        let mut restrictions = rtk_policy::MandatoryRestrictions::default();
        let mut passed = true;
        for edit in [edit_first, !edit_first] {
            if edit {
                let change = rtk_policy::apply_role_edit_verified(
                    &current,
                    tightened.clone(),
                    p(3),
                    &editors,
                    &editor.verifying_key(),
                    "change posting rights",
                    now,
                )?;
                passed &= change.tightens_existing;
                current = change.role;
                restrictions
                    .denied_rights
                    .extend(change.tightening_denied_rights);
            } else {
                for token in [None, Some(&snapshot)] {
                    let decision = effective_authority(&AuthorityInput {
                        role_rights: &current.rights,
                        restrictions: &restrictions,
                        token,
                        ..input
                    });
                    passed &= decision.allowed != edit_first;
                }
            }
        }
        race.push(check(
            if edit_first {
                "role tightening before dispatch stops queued work"
            } else {
                "dispatch before role tightening uses the earlier version"
            },
            passed,
        ));
    }
    race.push(check(
        "revocation feed invalidates a previously admitted token",
        matches!(
            verify(now, now, &token.revocation_ids(root)?),
            Err(PolicyError::TokenRevoked)
        ),
    ));
    // NG-03. The workflow survives the executor. Its replacement must
    // recheck the delegated token even though it holds the next claim.
    let mut delegate = rtk_policy::Delegate {
        principal: p(1),
        parent: p(3),
        class: rtk_types::DelegateClass::D1,
        token_ids: token.revocation_ids(root)?,
        active: true,
    };
    race.push(check(
        crate::coverage::DELEGATE_RESUME,
        durable_resume(now, &mut delegate, |at, revoked| {
            verify(at, at, revoked)
                .map(|_| ())
                .map_err(|error| error.outcome())
        })?,
    ));
    for boundary in [
        Boundary::Dispatch,
        Boundary::Injection,
        Boundary::ToolCall,
        Boundary::SecretUse,
        Boundary::AttemptJournal,
        Boundary::BudgetReservation,
        Boundary::ExternalCall,
        Boundary::EgressDelivery,
    ] {
        let decide = |now, revoked| {
            effective_authority(&AuthorityInput {
                boundary,
                now,
                revoked,
                ..input
            })
        };
        race.push(check(
            &format!("{boundary:?} refuses revoked or expired cached authority"),
            decide(now, false).allowed
                && decide(now, true).denied_by == Some(AuthorityConjunct::NotRevoked)
                && decide(fast.now(), false).denied_by
                    == Some(AuthorityConjunct::TokenOrGrantScope),
        ));
    }
    use rtk_policy::{AuthorizationDecision, BrokerConsentFilter, ConsentWorld, RuleRef};
    use rtk_proto::{
        ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    };
    let action = ConsentAction::Dispatch;
    let mut manifest = ConsentManifest {
        principal: p(2),
        version: 1,
        base_version: None,
        issued_at: now,
        rules: vec![ConsentRule::new(
            ConsentSubject::Anyone,
            action,
            ConsentDecision::Allow,
            None,
            ConsentScope::Global,
            Some(now.saturating_add(DurationMs::from_hours(1))),
            false,
            None,
            None,
        )?],
    };
    let filter = BrokerConsentFilter::issue(
        &manifest,
        &manifest.rules.iter().map(RuleRef::from_rule).collect(),
        &issuer,
        now,
        "broker",
        holder,
        None,
        rng,
    )?;
    let world = ConsentWorld {
        sender: Some(p(1)),
        operation: Some("send".into()),
        ..Default::default()
    };
    let permitted = |time, head| filter.permits(time, action, WakeLevel::None, &world, &[], head);
    let admitted = effective_authority(&input);
    manifest.base_version = Some(1);
    manifest.version = 2;
    manifest.rules = vec![ConsentRule::new(
        ConsentSubject::Anyone,
        action,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    )?];
    let tightened = rtk_policy::evaluate_private_consent(
        now,
        Some(&manifest),
        action,
        &world,
        rtk_proto::PrincipalKind::Human,
        None,
    );
    let current = effective_authority(&AuthorityInput {
        consent: Some(&tightened),
        ..input
    });
    let checks = results.entry("H-RACE-5").or_default();
    checks.push(check(
        "broker admitted the old consent before tightening",
        filter.applies_at(now, action) && permitted(now, now)? && admitted.allowed,
    ));
    for (name, decision) in [
        (
            "broker first",
            AuthorizationDecision::stricter(admitted.clone(), current.clone()),
        ),
        (
            "endpoint first",
            AuthorizationDecision::stricter(current, admitted),
        ),
    ] {
        checks.push(check(
            name,
            !decision.allowed
                && decision.denied_by == Some(AuthorityConjunct::RecipientConsent)
                && decision.outcome == Some(Outcome::DeclinedByRecipientPolicy),
        ));
    }
    checks.push(check(
        "a stale consent filter revocation head cannot authorize dispatch",
        permitted(deadline, now)? && refused(permitted(fast.now(), now), Outcome::PolicyInputStale),
    ));
    let skew = results.entry("H-CNT-3").or_default();
    skew.push(check(
        "only the slow clock still accepts the cached token",
        effective_authority(&input).allowed
            && !effective_authority(&AuthorityInput {
                now: fast.now(),
                ..input
            })
            .allowed,
    ));
    skew.push(check(
        "future and expired revocation heads fail closed",
        refused(
            verify(slow.now(), fast.now(), &[]),
            Outcome::PolicyInputStale,
        ) && refused(
            verify(fast.now(), slow.now(), &[]),
            Outcome::PolicyInputStale,
        ),
    ));
    Ok(())
}

fn durable_resume(
    now: Timestamp,
    delegate: &mut rtk_policy::Delegate,
    authorize: impl Fn(Timestamp, &[Vec<u8>]) -> Result<(), Outcome>,
) -> Result<bool, Error> {
    use rtk_delivery::{ClaimCoordinator, Workflow, WorkflowStep, WorkflowStepState};
    use std::io::Write;
    let id = request();
    let roster = [
        (d(1), delegate.principal),
        (d(2), delegate.principal),
        (d(3), delegate.parent),
    ];
    let mut claims = ClaimCoordinator::anycast(
        id,
        roster
            .into_iter()
            .filter_map(|(device, principal)| (principal == delegate.principal).then_some(device))
            .collect(),
    )?;
    claims.set_quorum(rtk_delivery::QuorumStatus::Established);
    let lease = DurationMs::from_secs(30);
    if !refused(
        claims.acquire(d(3), now, lease),
        Outcome::DeclinedByExecutor,
    ) {
        return Ok(false);
    }
    let first = claims.acquire(d(1), now, lease)?;
    let compensation = RequestId::from_bytes([2; 16]);
    let mut workflow = Workflow::new(vec![
        WorkflowStep {
            request: id,
            effect_class: EffectClass::E2,
            dependencies: BTreeSet::new(),
            compensation: Some(compensation),
        },
        WorkflowStep {
            request: compensation,
            effect_class: EffectClass::E1,
            dependencies: [id].into(),
            compensation: None,
        },
    ])?;
    workflow.begin(
        id,
        authorize(now, &[]),
        &claims,
        d(1),
        first.claim_generation,
        now,
    )?;
    let io = |_| Error::Worker;
    let mut saved = tempfile::NamedTempFile::new().map_err(io)?;
    saved
        .write_all(&rtk_codec::to_vec(&workflow)?)
        .map_err(io)?;
    saved.as_file().sync_all().map_err(io)?;
    let path = saved.into_temp_path();
    let revoked = delegate.teardown();
    let at = first.lease_expires_at;
    let next = claims.acquire(d(2), at, lease)?;
    let mut restored: Workflow = rtk_codec::from_slice(&std::fs::read(path).map_err(io)?)?;
    let mut control = restored.clone();
    control.resume(
        id,
        authorize(at, &[]),
        &claims,
        d(2),
        next.claim_generation,
        at,
    )?;
    let denied = restored.resume(
        id,
        authorize(at, &revoked),
        &claims,
        d(2),
        next.claim_generation,
        at,
    );
    Ok(!delegate.active
        && !revoked.is_empty()
        && delegate.teardown().is_empty()
        && refused(denied, Outcome::PolicyDenied)
        && restored.state(id) == Some(WorkflowStepState::Executing)
        && refused(
            restored.check_execution(id, &claims, d(2), next.claim_generation, at),
            Outcome::Fenced,
        )
        && refused(
            restored.check_execution(id, &claims, d(1), first.claim_generation, at),
            Outcome::Fenced,
        )
        && control
            .check_execution(id, &claims, d(2), next.claim_generation, at)
            .is_ok())
}

fn privacy(
    results: &mut Results,
    rng: &mut SeededRng,
    signer: &SigningKey,
    now: Timestamp,
) -> Result<(), Error> {
    use rtk_identity::{HandleNamespace, HandleResolution, OrgNamespace, OrgRoot};
    use rtk_proto::{Card, CardSubject};
    let directory = rtk_broker::Directory::default();
    let org = rtk_types::OrgId::from_bytes([7; 16]);
    let root_key = SigningKey::generate(rng, KeyClass::OrgRoot);
    let mut root = OrgRoot::new(org, root_key.verifying_key());
    root.pin_namespace(&Signed::sign(
        OrgNamespace {
            org,
            domain: "org.example".into(),
            root_generation: 0,
        },
        &root_key,
    )?)?;
    let mut handles = HandleNamespace::new("org.example", &root)?;
    handles.reserve("private@org.example")?;
    handles.issue("listed@org.example", p(1))?;
    let checks = results.entry("H-ADV-8").or_default();
    let absent = rtk_broker::refusal(&rtk_broker::BrokerError::not_found());
    let reference = rtk_codec::to_vec(&absent)?;
    let uniform = |error: Option<rtk_broker::BrokerError>, cost: u64| -> Result<bool, Error> {
        let Some(error) = error else { return Ok(false) };
        let response = rtk_broker::refusal(&error);
        let delivered = rtk_broker::refusal_floor(&error, std::time::Duration::from_millis(cost));
        Ok(rtk_codec::to_vec(&response)? == reference
            && response.open::<rtk_proto::Refused>()?.outcome == Outcome::NotFound
            && delivered == Some(std::time::Duration::from_millis(cost.max(25))))
    };
    let lookup = |subject| {
        directory
            .get(subject)
            .ok_or_else(rtk_broker::BrokerError::not_found)
            .err()
    };
    use rtk_types::Discoverability;
    for subject in [CardSubject::Space(space()), CardSubject::Principal(p(1))] {
        let card = Signed::sign(
            Card {
                subject,
                version: 1,
                name: "listed".into(),
                description: String::new(),
                capabilities: vec![],
                accepted_operations: vec![],
                join_mode: None,
                admission_key: None,
                label: Some(ConfidentialityLabel::Sealed),
                label_history: String::new(),
                owner: p(1),
                egress: Some(Default::default()),
                availability: None,
                gateway: None,
                handle: None,
                issued_at: now,
            },
            signer,
        )?;
        let unknown = uniform(lookup(subject), 0)?;
        directory.project(subject, Discoverability::Listed, Some(card.clone()));
        let visible = directory.get(subject).is_some() && directory.search("listed", 0).len() == 1;
        for visibility in [Discoverability::Unlisted, Discoverability::Private] {
            directory.project(subject, visibility, Some(card.clone()));
            checks.push(check(
                "unlisted space or principal returns the same timed refusal as absent",
                unknown
                    && visible
                    && directory.search("", 0).is_empty()
                    && uniform(lookup(subject), 9)?,
            ));
        }
    }
    let rates = rtk_links::discovery::RateDecision {
        caller: true,
        identity: true,
        org: true,
    };
    let resolve = |query| {
        rtk_links::discovery::resolve_handle(&handles, query, rates, now)
            .err()
            .map(|e| rtk_broker::BrokerError::from_outcome(&e))
    };
    checks.push(check(
        "reserved and unissued handles are indistinguishable at the response floor",
        matches!(
            handles.resolve("listed@org.example", now),
            HandleResolution::Principal(_)
        ) && uniform(resolve("private@org.example"), 7)?
            && uniform(resolve("absent@org.example"), 1)?
            && uniform(resolve("invalid"), 1)?,
    ));
    checks.push(check(
        "a lookup over the timing floor cannot be released before it completes",
        uniform(resolve("private@org.example"), 31)?,
    ));
    Ok(())
}

// NG-08 uses the principal authenticated by the remote home lookup.
// Dispatch eligibility and the permitted wake level are separate decisions.
pub(super) fn federated_anycast(
    remote: PrincipalId,
    rights: &rtk_wake::WakeRights,
    now: Timestamp,
) -> Result<bool, Error> {
    use rtk_policy::{ConsentWorld, combine_executor_results, evaluate_private_consent};
    use rtk_proto::{
        ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
        PrincipalKind,
    };
    let world = ConsentWorld {
        sender: Some(remote),
        operation: Some("send".into()),
        ..Default::default()
    };
    let expires = now.saturating_add(DurationMs::from_mins(5));
    let mut eligible = BTreeSet::new();
    let mut decisions = Vec::new();
    let mut grants = Vec::new();
    let mut budgets = rtk_wake::WakeBudgetLedger::new(
        rtk_wake::WakeBudget::new(2, DurationMs::from_secs(1)),
        rtk_wake::WakeBudget::new(2, DurationMs::from_secs(1)),
    );
    let mut coalescer = rtk_wake::WakeCoalescer::new(DurationMs::from_secs(1));
    let cycles = rtk_wake::WakeCycleDetector::new(DurationMs::from_secs(1), 16, 4);
    for (id, decision) in [(3, ConsentDecision::Deny), (4, ConsentDecision::Allow)] {
        let recipient = p(id);
        let rule = |action, ceiling| {
            ConsentRule::new(
                ConsentSubject::Principal(remote),
                action,
                decision,
                ceiling,
                ConsentScope::Global,
                Some(expires),
                false,
                None,
                None,
            )
        };
        let manifest = ConsentManifest {
            principal: recipient,
            version: 1,
            base_version: None,
            issued_at: now,
            rules: vec![
                rule(ConsentAction::Dispatch, None)?,
                rule(ConsentAction::Wake, Some(WakeLevel::Normal))?,
            ],
        };
        let consent = |action| {
            evaluate_private_consent(
                now,
                Some(&manifest),
                action,
                &world,
                PrincipalKind::Human,
                None,
            )
        };
        let other = ConsentWorld {
            sender: Some(p(9)),
            ..world.clone()
        };
        if evaluate_private_consent(
            now,
            Some(&manifest),
            ConsentAction::Dispatch,
            &other,
            PrincipalKind::Human,
            None,
        )
        .is_allow()
        {
            return Ok(false);
        }
        let dispatch = consent(ConsentAction::Dispatch);
        if dispatch.is_allow() {
            eligible.insert(d(id as u8));
        }
        decisions.push(dispatch);
        let ceiling = match consent(ConsentAction::Wake) {
            ConsentResult::Allow {
                ceiling: Some(level),
            } => level,
            _ => WakeLevel::None,
        };
        let wake = rtk_wake::WakeRequest::new(WakeLevel::Urgent, [recipient])?;
        grants.push(rtk_wake::grant_wake(rtk_wake::WakeGrantInput {
            now,
            sender: remote,
            recipient,
            request: &wake,
            rights,
            consent_ceiling: ceiling,
            quiet_hours_ceiling: WakeLevel::Urgent,
            budgets: &mut budgets,
            coalescer: &mut coalescer,
            group: None,
            role: None,
            message_seq: None,
            cycles: &cycles,
        })?);
    }
    combine_executor_results(&decisions)?;
    let mut claims = rtk_delivery::ClaimCoordinator::anycast(request(), eligible)?;
    claims.set_quorum(rtk_delivery::QuorumStatus::Established);
    let lease = DurationMs::from_secs(10);
    Ok(refused(
        combine_executor_results(&decisions[..1]),
        Outcome::NoWillingExecutor,
    ) && refused(
        claims.acquire(d(3), now, lease),
        Outcome::DeclinedByExecutor,
    ) && claims.acquire(d(4), now, lease)?.holder == d(4)
        && grants[0].outcome()
            == Some(Outcome::WakeDenied {
                reason: Some(rtk_types::WakeReason::RecipientPolicy),
            })
        && grants[1].granted == WakeLevel::Normal)
}
