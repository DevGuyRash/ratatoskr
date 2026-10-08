mod common;
use common::*;
use proptest::prelude::*;
use rtk_explain::preflight::*;
use rtk_policy::*;
use rtk_proto::*;
use rtk_types::*;
use std::collections::BTreeSet;

#[test]
fn unpublished_is_unknown_and_snapshot_is_byte_identical() {
    let mut s = snapshot();
    let a = action();
    s.recipients.get_mut(&principal(2)).unwrap().published = None;
    // Full deterministic projection of every snapshot field, including the private wake and
    // approval counters supplied by dependency Debug impls. No serialization mutates state.
    let before = format!("{s:?}").into_bytes();
    let r = evaluate(&s, &a);
    assert_eq!(
        r.recipients[0].decision,
        Decision::Unknown(NotEvaluatedReason::UnpublishedConsent)
    );
    assert_eq!(
        r.decision,
        Decision::Unknown(NotEvaluatedReason::UnpublishedConsent)
    );
    assert_eq!(r.snapshot_id, s.id);
    assert_eq!(r.source, SnapshotSource::CacheOnly);
    assert!(r.advisory);
    assert_eq!(before, format!("{s:?}").into_bytes());
}

proptest! {
    #[test]
    fn authority_and_consent_parity(granted in any::<bool>(), revoked in any::<bool>(), denied in any::<bool>(), published in any::<bool>(), at in 0u64..150_000) {
        let mut s = snapshot();
        let mut a = action();
        s.now = Timestamp::from_millis(at);
        s.authority.revoked = revoked;
        if !granted { s.authority.role_rights.clear(); }
        s.recipients.get_mut(&principal(2)).unwrap().published = published.then(|| publication(if denied { ConsentDecision::Deny } else { ConsentDecision::Allow }, false));
        a.operation.target = Some(principal(2));
        let recipient = &a.recipients[&principal(2)];
        let p = &s.recipients[&principal(2)];
        let result = rtk_explain::consent::evaluate(s.now, p.published.as_ref(), recipient.action, &recipient.world, p.kind);
        let execution = effective_authority(&AuthorityInput { registry: &s.registry, principal: s.authority.principal,
            operation: &a.operation, role_rights: &s.authority.role_rights, grants: &s.authority.grants,
            token: s.authority.token.as_ref(), inherited: &s.authority.inherited, restrictions: &s.authority.restrictions,
            member: s.authority.member.as_ref(), space_minimums: s.authority.minimums.as_ref(), consent: Some(&result),
            revoked, boundary: a.boundary, now: s.now });
        prop_assert_eq!(evaluate(&s, &a).authority.outcome(), execution.outcome);
    }

    #[test]
    fn wake_parity_and_nonconsumption(capacity in 0u32..8, quiet in 0usize..4, ceiling in 0usize..4, requested in 1usize..4, consent_ceiling in 0usize..4, inherited_ceiling in 0usize..4) {
        let levels = [WakeLevel::None, WakeLevel::Normal, WakeLevel::Urgent, WakeLevel::Interrupt];
        let mut s = snapshot();
        let mut a = action();
        s.wake.budgets = rtk_wake::WakeBudgetLedger::new(rtk_wake::WakeBudget::new(capacity, DurationMs::from_secs(60)), rtk_wake::WakeBudget::new(capacity, DurationMs::from_secs(60)));
        s.wake.rights.ceiling = levels[ceiling];
        s.recipients.get_mut(&principal(2)).unwrap().published = Some(publication_with_ceiling(ConsentDecision::Allow, false, levels[consent_ceiling]));
        s.recipients.get_mut(&principal(2)).unwrap().quiet_hours_ceiling = levels[quiet];
        let request = rtk_wake::WakeRequest::new(levels[requested], [principal(2)]).unwrap();
        a.kind = ActionKind::Send(request.clone());
        s.authority.inherited = InheritedConstraints::new([Constraint::WakeCeiling(levels[inherited_ceiling])].into());
        let before = format!("{s:?}").into_bytes();
        let mut budgets = s.wake.budgets.clone();
        let mut coalescer = s.wake.coalescer.clone();
        let execution = rtk_wake::grant_wake(rtk_wake::WakeGrantInput { now: s.now, sender: s.authority.principal,
            recipient: principal(2), request: &request, rights: &s.wake.rights, consent_ceiling: levels[consent_ceiling],
            quiet_hours_ceiling: levels[quiet], budgets: &mut budgets, coalescer: &mut coalescer,
            group: s.wake.group, role: s.wake.role.as_ref(), message_seq: s.wake.message_seq, cycles: &s.wake.cycles }).unwrap();
        let r = evaluate(&s, &a);
        if levels[requested] > levels[inherited_ceiling] {
            prop_assert_eq!(&r.decision, &Decision::Refused(Outcome::PolicyDenied));
            prop_assert!(r.recipients[0].wake.is_none());
        } else {
            prop_assert_eq!(r.recipients[0].wake.as_ref(), Some(&execution));
        }
        prop_assert_eq!(&before, &format!("{s:?}").into_bytes());
        prop_assert_eq!(rtk_codec::to_vec(&r).unwrap(), rtk_codec::to_vec(&evaluate(&s, &a)).unwrap());
    }
}

#[test]
fn send_binds_authority_to_wake_and_each_recipient() {
    let mut s = snapshot();
    let mut a = action();
    s.authority.inherited =
        InheritedConstraints::new([Constraint::WakeCeiling(WakeLevel::Normal)].into());
    a.kind =
        ActionKind::Send(rtk_wake::WakeRequest::new(WakeLevel::Interrupt, [principal(2)]).unwrap());
    for declared in [WakeLevel::None, WakeLevel::Normal, WakeLevel::Interrupt] {
        a.operation.wake_requested = declared;
        assert_eq!(
            evaluate(&s, &a).decision,
            Decision::Refused(Outcome::PolicyDenied)
        );
    }
    a.kind = ActionKind::Send(rtk_wake::WakeRequest::none());
    s.authority.inherited = InheritedConstraints::new([Constraint::Target(principal(2))].into());
    a.operation.target = Some(principal(2));
    s.recipients
        .insert(principal(3), s.recipients[&principal(2)].clone());
    a.recipients
        .insert(principal(3), a.recipients[&principal(2)].clone());
    let report = evaluate(&s, &a);
    assert_eq!(report.recipients[0].decision, Decision::Allowed);
    assert_eq!(
        report.recipients[1].decision,
        Decision::Refused(Outcome::PolicyDenied)
    );
    assert_eq!(report.decision, Decision::Refused(Outcome::PolicyDenied));
}

#[test]
fn send_rejects_targets_missing_from_recipient_inputs() {
    let s = snapshot();
    let mut a = action();
    a.operation.target = Some(principal(3));
    assert_eq!(
        evaluate(&s, &a).decision,
        Decision::Refused(Outcome::HeaderMismatch)
    );
    a.operation.target = None;
    a.kind =
        ActionKind::Send(rtk_wake::WakeRequest::new(WakeLevel::Normal, [principal(3)]).unwrap());
    assert_eq!(
        evaluate(&s, &a).decision,
        Decision::Refused(Outcome::HeaderMismatch)
    );
}

#[test]
fn burn_floor_acceptance_and_quote_conflicts_are_shared() {
    use rtk_retention::{derivatives::*, policy::*};
    let s = snapshot();
    let mut a = action();
    let envelope = Envelope::new(
        DurationMs::from_days(1),
        Ceiling::Finite(DurationMs::from_days(3)),
        true,
        Generation(1),
    )
    .unwrap();
    let class = HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    };
    a.burn = Some(BurnInput {
        envelope: envelope.clone(),
        class: class.clone(),
        acceptance: Some(AcceptanceContract::c1(s.now)),
        quote: None,
        secret_expiry: Some(s.now),
    });
    let r = evaluate(&s, &a);
    assert!(
        r.burn_conflicts
            .contains(&Outcome::BurnConflictsRetentionFloor)
    );
    assert!(
        r.burn_conflicts
            .contains(&Outcome::BurnConflictsAcceptanceContract)
    );
    assert_eq!(
        r.burn_conflicts[0],
        check_send(&envelope, &class, s.now).unwrap_err().outcome()
    );
    let target = SourceClass {
        source: MessageRef {
            space: SpaceId::from_bytes([1; 16]),
            seq: Seq(1),
            header_digest: HeaderDigest::from_bytes([1; 32]),
        },
        sequenced_at: s.now,
        burn: class,
        retention: envelope.retention,
    };
    let mut reply = target.clone();
    reply.burn.triggers = BurnClass::new([]);
    let burn = a.burn.as_mut().unwrap();
    burn.quote = Some((reply, target));
    assert!(
        evaluate(&s, &a)
            .burn_conflicts
            .contains(&Outcome::QuoteWeakensClass)
    );
}

#[test]
fn pending_secret_evaluator_cannot_predict_success_or_zero_rate() {
    let s = snapshot();
    let mut a = action();
    a.kind = ActionKind::Secret(SecretInput {
        handle: SecretHandleId::from_bytes([1; 16]),
        recipients: [(
            principal(2),
            SecretRecipient {
                mode: SecretMode::S2Contained,
                uses: BTreeSet::from([UseClass::Mediated(MraClass::Mra4)]),
                enforcement: EnforcementClass::X2,
                custodian: CustodianClass::Sc2,
            },
        )]
        .into(),
    });
    let r = evaluate(&s, &a);
    let unknown = Decision::Unknown(NotEvaluatedReason::SecretEvaluatorNotWired);
    assert_eq!(r.decision, unknown);
    let secret = r.secret.unwrap();
    assert_eq!(secret.recipients[&principal(2)], unknown);
    assert_eq!(secret.reveal_equivalence, unknown);
    assert!(secret.aggregate_rate.is_none());
}

#[test]
fn reports_labels_history_destinations_combinations_and_bound_causes() {
    let mut s = snapshot();
    s.bounds = rtk_labels::Bounds::violated([Param::KtWitnessK]);
    s.labels.inputs.kt.required_witnesses = 1;
    s.combinations.sender_privacy_requested = true;
    let r = evaluate(&s, &action());
    assert!(!r.combinations.prohibited.is_empty());
    assert!(
        r.unavailable_guarantees
            .iter()
            .filter_map(|v| v.as_ref().ok())
            .any(|g| g.unavailable.as_ref().and_then(|u| u.outcome.as_ref())
                == Some(&Outcome::BoundViolated {
                    parameter: Param::KtWitnessK
                }))
    );
    assert!(r.label.presentable_label().is_none());
    assert!(
        r.label_lines
            .declared_destinations
            .contains("Members declare")
    );
    assert!(r.label_lines.history.contains("history"));
    assert_eq!(r.label, {
        let mut l = rtk_labels::labels::evaluate(&s.labels.inputs, s.now);
        rtk_labels::combinations::apply_reductions(&mut l, &s.combinations);
        l
    });
}

#[test]
fn registry_retention_contract_controls_effect_class() {
    let mut s = snapshot();
    let mut a = action();
    let mut descriptor = OperationDescriptor::new(
        "test.external",
        "test/1",
        [],
        OpClass::Act,
        EffectClass::E2,
        E3Stance::AtMostOnce,
        false,
        false,
    )
    .unwrap();
    descriptor.external_retention_window = Some(DurationMs::from_secs(1));
    s.registry.register(descriptor).unwrap();
    a.operation.op = "test.external".into();
    a.recipients.clear();
    let report = evaluate(&s, &a);
    assert_eq!(
        report.effect.classification.unwrap().class(),
        EffectClass::E3
    );
}

#[test]
fn author_withholding_is_reported_without_rejecting_registration() {
    let mut s = snapshot();
    let mut a = action();
    s.projections
        .accept(ConsentProjection {
            principal: principal(3),
            space: a.operation.space.unwrap(),
            cg: 1,
            value: DerivativeValue::Allow,
            bridge_attachments: [].into(),
            published_at: now(),
        })
        .unwrap();
    a.authors.push(AuthorInput {
        author: principal(3),
        space: a.operation.space.unwrap(),
        message_policy: DerivativePolicy {
            cross_post: DerivativeValue::Allow,
            ..DerivativePolicy::default()
        },
        kind: DerivativeKind::Bridge {
            platform: "test".into(),
        },
        attachment: None,
        freshness: DurationMs::from_hours(1),
    });
    let report = evaluate(&s, &a);
    assert_eq!(
        report.authors[0].verdict,
        Ok(DerivativeExportDecision::Withheld)
    );
    assert_eq!(report.decision, Decision::Allowed);
}
