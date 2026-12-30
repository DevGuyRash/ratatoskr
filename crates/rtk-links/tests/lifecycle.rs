mod common;
use common::*;
use rtk_links::{machine::*, *};
use rtk_types::*;

#[test]
fn gateway_limit_counts_only_included_messages() {
    let mut input = spec(61, LinkLevel::L3, LinkVerb::View);
    input.sources = (1..=65).map(source).collect();
    assert_eq!(
        prepare(input.clone(), &authority_for(&input), NOW, &registry())
            .err()
            .unwrap()
            .outcome(),
        Outcome::Malformed
    );
    input.sources[0].derivative_allowed = false;
    let plan = prepare(input.clone(), &authority_for(&input), NOW, &registry()).unwrap();
    assert_eq!(plan.declaration().skipped.len(), 1);
}

#[test]
fn c1_defaults_maxima_caps_and_modes() {
    for (level, verb, default, max) in [
        (
            LinkLevel::L0,
            LinkVerb::View,
            DurationMs::from_days(90),
            DurationMs::from_days(365),
        ),
        (
            LinkLevel::L1,
            LinkVerb::View,
            DurationMs::from_days(7),
            DurationMs::from_days(30),
        ),
        (
            LinkLevel::L2,
            LinkVerb::Post,
            DurationMs::from_days(7),
            DurationMs::from_days(30),
        ),
        (
            LinkLevel::L3,
            LinkVerb::View,
            DurationMs::from_hours(1),
            DurationMs::from_hours(24),
        ),
        (
            LinkLevel::L1,
            LinkVerb::JoinGuest,
            DurationMs::from_hours(24),
            DurationMs::from_days(7),
        ),
        (
            LinkLevel::L2,
            LinkVerb::Enroll,
            DurationMs::from_hours(24),
            DurationMs::from_days(7),
        ),
    ] {
        let plan = prepare(spec(1, level, verb), &authority(), NOW, &registry()).unwrap();
        assert_eq!(plan.declaration().expiry, NOW.saturating_add(default));
        let mut capped = authority();
        let cap = NOW.saturating_add(DurationMs::from_mins(10));
        capped.ceiling_at = Some(cap);
        let capped_plan = prepare(spec(1, level, verb), &capped, NOW, &registry()).unwrap();
        assert_eq!(capped_plan.declaration().expiry, cap);
        capped.ceiling_at = Some(NOW);
        assert_eq!(
            prepare(spec(1, level, verb), &capped, NOW, &registry())
                .err()
                .unwrap()
                .outcome(),
            Outcome::TargetBurned
        );
        let mut s = spec(2, level, verb);
        s.expiry = Some(
            NOW.saturating_add(max)
                .saturating_add(DurationMs::from_millis(1)),
        );
        assert!(matches!(
            prepare(s.clone(), &authority_for(&s), NOW, &registry())
                .err()
                .unwrap()
                .outcome(),
            Outcome::BoundViolated { .. }
        ));
        if matches!(verb, LinkVerb::JoinGuest | LinkVerb::Enroll)
            || (level == LinkLevel::L3 && verb == LinkVerb::View)
        {
            assert_eq!(plan.declaration().mode, RetrievalMode::Once);
            assert_eq!(plan.declaration().uses, Some(1));
        }
    }
    let mut s = spec(3, LinkLevel::L1, LinkVerb::View);
    let mut a = source(1);
    a.burn_at = Some(NOW.saturating_add(DurationMs::from_days(2)));
    let mut b = source(2);
    b.ceiling_at = Some(NOW.saturating_add(DurationMs::from_days(1)));
    s.sources = vec![a, b];
    let plan = prepare(s.clone(), &authority_for(&s), NOW, &registry()).unwrap();
    assert_eq!(
        plan.declaration().expiry,
        NOW.saturating_add(DurationMs::from_days(1))
    );
    assert!(plan.declaration().serving_only);
}

#[test]
fn creation_rights_ceiling_immutable_scope_and_denials() {
    for right in ["link:create:*", "declassify"] {
        let mut a = authority();
        a.rights.retain(|r| r.as_str() != right);
        assert!(prepare(spec(1, LinkLevel::L1, LinkVerb::View), &a, NOW, &registry()).is_err());
    }
    for (level, verb) in [
        (LinkLevel::L0, LinkVerb::Post),
        (LinkLevel::L3, LinkVerb::Enroll),
        (LinkLevel::L3, LinkVerb::JoinGuest),
    ] {
        assert!(prepare(spec(1, level, verb), &authority(), NOW, &registry()).is_err());
    }
    for kind in [0, 1, 2] {
        let mut s = spec(1, LinkLevel::L1, LinkVerb::View);
        let mut a = source(1);
        if kind == 0 {
            a.kind = Kind::Secret;
        } else {
            a.per_principal_burn = true;
        }
        s.sources.push(a);
        assert!(prepare(s.clone(), &authority_for(&s), NOW, &registry()).is_err());
    }
    let mut s = spec(1, LinkLevel::L1, LinkVerb::View);
    let mut denied = source(2);
    denied.derivative_allowed = false;
    s.sources = vec![source(1), denied];
    let plan = prepare(s.clone(), &authority_for(&s), NOW, &registry()).unwrap();
    assert_eq!(plan.declaration().skipped.len(), 1);
    assert_eq!(
        plan.declaration().scope,
        rtk_proto::ApprovalScope::Resolved(vec![(Seq(1), HeaderDigest::from_bytes([1; 32]))])
    );
    let mut a = authority();
    a.source_label = ConfidentialityLabel::HostConfidential;
    assert!(prepare(spec(1, LinkLevel::L3, LinkVerb::View), &a, NOW, &registry()).is_err());
    assert!(
        prepare(
            spec(1, LinkLevel::L1, LinkVerb::JoinGuest),
            &a,
            NOW,
            &registry()
        )
        .is_err()
    );
    a.locked = true;
    let mut s = spec(1, LinkLevel::L1, LinkVerb::JoinGuest);
    s.approve_on_redeem = true;
    assert!(prepare(s, &a, NOW, &registry()).is_err());
}

#[test]
fn enrollment_links_cannot_unlock_membership() {
    let mut a = authority();
    a.locked = true;
    for verb in [LinkVerb::JoinGuest, LinkVerb::Enroll] {
        let mut s = spec(22, LinkLevel::L2, verb);
        s.approve_on_redeem = true;
        assert!(prepare(s, &a, NOW, &registry()).is_err());
    }
}

#[test]
fn sealed_drop_boxes_require_a_holder_factor() {
    let (live, _) = activate(spec(24, LinkLevel::L1, LinkVerb::Post));
    assert!(NewLink::new(live, Some(cipher()), None).is_err());
}

#[test]
fn ledger_precedes_activation_and_post_quota_is_enforced() {
    let mut s = spec(1, LinkLevel::L1, LinkVerb::View);
    s.uses = Some(2);
    let plan = prepare(s.clone(), &authority_for(&s), NOW, &registry()).unwrap();
    assert!(
        plan.activate(
            &rtk_labels::DisclosureLedger::new(space()),
            &effect_key(),
            NOW
        )
        .is_err()
    );
    let mut s = spec(1, LinkLevel::L1, LinkVerb::View);
    s.uses = Some(2);
    let (live, ledger) = activate(s);
    assert_eq!(ledger.entries().count(), 1);
    let mut row = NewLink::new(live, Some(cipher()), None)
        .unwrap()
        .into_record();
    row.redeem(IpClass::Public, &facts(), NOW).unwrap();
    assert_eq!(row.redemptions(), 1);
    row.redeem(IpClass::Public, &facts(), NOW).unwrap();
    assert_eq!(row.state(NOW), State::Consumed);
    assert!(!row.ciphertext_present());
    assert_eq!(
        row.redeem(IpClass::Public, &facts(), NOW)
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
}

#[test]
fn repeatable_view_posts_keep_constant_size_state() {
    let (new, _) = row(44, LinkLevel::L1, RetrievalMode::Repeatable);
    let mut record = new.into_record();
    let initial_size = rtk_codec::to_vec(&record).unwrap().len();
    for _ in 0..100_001 {
        record.redeem(IpClass::Public, &facts(), NOW).unwrap();
    }
    assert_eq!(record.redemptions(), 100_001);
    assert_eq!(record.state(NOW), State::Live);
    assert!(rtk_codec::to_vec(&record).unwrap().len() < initial_size + 64);
}

#[test]
fn creation_uses_registry_rights_and_binds_approval_to_immutable_scope() {
    let mut auth = authority();
    auth.rights.retain(|r| r.as_str() != "declassify");
    auth.rights
        .insert(rtk_policy::Right::new("declassify:another-object").unwrap());
    assert!(
        prepare(
            spec(70, LinkLevel::L1, LinkVerb::View),
            &auth,
            NOW,
            &registry()
        )
        .is_err()
    );
    auth.rights
        .retain(|r| !r.as_str().starts_with("declassify"));
    for verb in [LinkVerb::JoinGuest, LinkVerb::Enroll, LinkVerb::Post] {
        assert!(prepare(spec(70, LinkLevel::L1, verb), &auth, NOW, &registry()).is_ok());
    }
    let s = spec(70, LinkLevel::L3, LinkVerb::View);
    let mut auth = authority();
    auth.confirmed_scope = Some(
        prepare(s.clone(), &auth, NOW, &registry())
            .unwrap()
            .declaration()
            .confirmation_scope()
            .unwrap(),
    );
    auth.approval_required = true;
    auth.approved_scope = Some([55; 32]);
    assert!(prepare(s.clone(), &auth, NOW, &registry()).is_err());
    auth.approved_scope = Some(rtk_proto::ApprovalScope::Resolved(vec![]).digest().unwrap());
    assert!(prepare(s, &auth, NOW, &registry()).is_ok());
    let mut ticket = spec(71, LinkLevel::L1, LinkVerb::JoinGuest);
    ticket.shortener = Some("https://short.example".into());
    assert!(prepare(ticket, &authority(), NOW, &registry()).is_err());
}

#[test]
fn gateway_and_shortener_origins_only_accept_https() {
    for level in [LinkLevel::L1, LinkLevel::L3] {
        let mut input = spec(77, level, LinkVerb::View);
        if level == LinkLevel::L1 {
            input.shortener = Some("https://short.example".into());
        }
        prepare(input.clone(), &authority(), NOW, &registry()).unwrap();
        for scheme in ["wss", "smtp", "imap"] {
            let origin = format!("{scheme}://example.org");
            if let Some(gateway) = &mut input.gateway {
                gateway.origin = origin;
            } else {
                input.shortener = Some(origin);
            }
            let error = prepare(input.clone(), &authority(), NOW, &registry())
                .err()
                .unwrap();
            assert_eq!(error.outcome(), Outcome::PolicyDenied);
        }
    }
}

#[test]
fn only_policy_required_l3_creation_needs_approval_and_ceremony() {
    for verb in [
        LinkVerb::View,
        LinkVerb::Post,
        LinkVerb::JoinGuest,
        LinkVerb::Enroll,
    ] {
        for level in [LinkLevel::L1, LinkLevel::L2] {
            let mut auth = authority();
            auth.approval_required = true;
            auth.approved_scope = None;
            auth.confirmed_scope = None;
            let plan = prepare(spec(75, level, verb), &auth, NOW, &registry()).unwrap();
            assert!(!plan.operation().approval_required);
            assert!(!plan.operation().ceremony_required);
            let event = plan
                .disclosure_event(attempt(75), &effect_key(), &signer())
                .unwrap();
            assert_eq!(event.record().statement.effect_class, EffectClass::E2);
        }
    }
    let mut s = spec(75, LinkLevel::L3, LinkVerb::View);
    s.sources.push(source(1));
    let mut auth = authority_for(&s);
    auth.approved_scope = None;
    auth.confirmed_scope = None;
    let plan = prepare(s.clone(), &auth, NOW, &registry()).unwrap();
    assert!(!plan.operation().approval_required);
    assert!(!plan.operation().ceremony_required);
    auth.approval_required = true;
    let missing = prepare(s.clone(), &auth, NOW, &registry()).err().unwrap();
    assert_eq!(missing.outcome(), Outcome::CeremonyRequired);
    let proposal = missing.proposal.unwrap();
    assert_eq!(
        prepare(s.clone(), &auth, NOW, &registry())
            .err()
            .unwrap()
            .proposal,
        Some(proposal)
    );
    let mut changed = s.clone();
    changed.sources.push(source(2));
    assert_ne!(
        prepare(changed, &auth, NOW, &registry())
            .err()
            .unwrap()
            .proposal,
        Some(proposal)
    );
    auth.confirmed_scope = Some([55; 32]);
    assert_eq!(
        prepare(s.clone(), &auth, NOW, &registry())
            .err()
            .unwrap()
            .outcome(),
        Outcome::CeremonyRequired
    );
    auth.confirmed_scope = missing.confirmation_scope;
    assert_eq!(
        prepare(s.clone(), &auth, NOW, &registry())
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    auth.approved_scope = Some(plan.declaration().scope.digest().unwrap());
    assert!(prepare(s, &auth, NOW, &registry()).is_ok());
}

#[test]
fn forbidden_links_are_refused_before_requesting_a_ceremony() {
    for forbidden in 0..3 {
        let mut s = spec(80, LinkLevel::L3, LinkVerb::View);
        let mut auth = authority();
        auth.approval_required = true;
        auth.approved_scope = None;
        auth.confirmed_scope = None;
        if forbidden == 2 {
            auth.source_label = ConfidentialityLabel::HostConfidential;
        } else {
            let mut included = source(1);
            included.kind = if forbidden == 0 {
                Kind::Secret
            } else {
                Kind::Text
            };
            included.per_principal_burn = forbidden == 1;
            s.sources.push(included);
        }
        let error = prepare(s, &auth, NOW, &registry()).err().unwrap();
        assert_eq!(error.outcome(), Outcome::PolicyDenied);
        assert_eq!(error.proposal, None);
        assert_eq!(error.confirmation_scope, None);
    }
}

#[test]
fn creation_proposals_bind_the_gateway_and_absolute_expiry() {
    let mut s = spec(81, LinkLevel::L3, LinkVerb::View);
    s.expiry = Some(NOW.saturating_add(DurationMs::from_mins(30)));
    let mut auth = authority();
    auth.approval_required = true;
    auth.confirmed_scope = None;
    let missing = prepare(s.clone(), &auth, NOW, &registry()).err().unwrap();
    assert_eq!(missing.outcome(), Outcome::CeremonyRequired);
    let original = missing.proposal.unwrap();
    let scope = missing.confirmation_scope.unwrap();
    assert_eq!(original.as_bytes(), &scope[..16]);
    auth.confirmed_scope = Some(scope);
    // The error supplies the whole binding; no retry with approval_required cleared.
    let draft = prepare(
        s.clone(),
        &auth,
        NOW.saturating_add(DurationMs::from_millis(1)),
        &registry(),
    )
    .unwrap();
    assert_eq!(draft.declaration().confirmation_scope().unwrap(), scope);
    let mut different_level = draft.declaration().clone();
    different_level.level = LinkLevel::L2;
    assert_ne!(
        different_level.confirmation_scope().unwrap(),
        auth.confirmed_scope.unwrap()
    );
    for field in 0..4 {
        let mut changed = s.clone();
        let gateway = changed.gateway.as_mut().unwrap();
        match field {
            0 => gateway.principal = PrincipalId::from_bytes([82; 16]),
            1 => gateway.origin = "https://other-gateway.example".into(),
            2 => gateway.declaration.operator = Some("another operator".into()),
            _ => {
                changed.expiry = Some(s.expiry.unwrap().saturating_add(DurationMs::from_millis(1)))
            }
        }
        assert_ne!(
            prepare(changed, &auth, NOW, &registry())
                .err()
                .unwrap()
                .proposal,
            Some(original)
        );
    }
    auth.confirmed_scope = None;
    // The wall clock is not part of the confirmed decision when the expiry is fixed.
    assert_eq!(
        prepare(
            s,
            &auth,
            NOW.saturating_add(DurationMs::from_millis(1)),
            &registry()
        )
        .err()
        .unwrap()
        .proposal,
        Some(original)
    );
}

#[test]
fn l3_bearer_is_bound_to_the_named_gateway_principal() {
    let (link, credential) = row(76, LinkLevel::L3, RetrievalMode::Repeatable);
    let header = credential.unwrap().authorization();
    let named = link.declaration().gateway.as_ref().unwrap().principal;
    link.authorize_header(Some(&header), Some(named)).unwrap();
    assert_eq!(
        link.authorize_header(Some(&header), Some(creator()))
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
}

#[test]
fn consumed_and_expired_links_keep_their_history_after_source_invalidation() {
    let mut once = row(78, LinkLevel::L1, RetrievalMode::Once).0.into_record();
    once.redeem(IpClass::Public, &facts(), NOW).unwrap();
    let mut burned = facts();
    burned.burned = true;
    assert_eq!(once.effective_state(&burned, NOW), State::Consumed);
    let live = row(79, LinkLevel::L1, RetrievalMode::Repeatable).0;
    assert_eq!(
        live.effective_state(&burned, live.declaration().expiry),
        State::Expired
    );
}
