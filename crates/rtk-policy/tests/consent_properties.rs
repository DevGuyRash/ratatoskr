use rtk_policy::*;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    PrincipalKind,
};
use rtk_types::{PrincipalId, SpaceId, Timestamp, WakeLevel};

#[path = "consent_properties/liveness.rs"]
mod liveness;

fn manifest(version: u64, rules: Vec<ConsentRule>) -> ConsentManifest {
    ConsentManifest {
        principal: PrincipalId::from_bytes([9; 16]),
        version,
        base_version: (version > 1).then_some(1),
        rules,
        issued_at: Timestamp::UNIX_EPOCH,
    }
}

fn rule(
    subject: ConsentSubject,
    decision: ConsentDecision,
    ceiling: Option<WakeLevel>,
    expiry: u64,
) -> ConsentRule {
    ConsentRule::new(
        subject,
        ConsentAction::Wake,
        decision,
        ceiling,
        ConsentScope::Global,
        Some(Timestamp::from_millis(expiry)),
        false,
        None,
        None,
    )
    .unwrap()
}

#[test]
fn unknown_subject_and_allow_ceilings_cannot_be_removed_by_narrowing() {
    let named = ConsentSubject::Principal(PrincipalId::from_bytes([1; 16]));
    let unknown = manifest(
        1,
        vec![rule(
            ConsentSubject::Unknown,
            ConsentDecision::Allow,
            None,
            1000,
        )],
    );
    let replacement = manifest(
        2,
        vec![rule(named.clone(), ConsentDecision::Allow, None, 1000)],
    );
    assert!(validate_narrowing(&unknown, &replacement).is_err());
    let capped = manifest(
        1,
        vec![rule(
            ConsentSubject::Anyone,
            ConsentDecision::Allow,
            Some(WakeLevel::Normal),
            1000,
        )],
    );
    for replacement in [
        rule(named, ConsentDecision::Allow, Some(WakeLevel::Normal), 1000),
        ConsentRule::new(
            ConsentSubject::Anyone,
            ConsentAction::Wake,
            ConsentDecision::Allow,
            Some(WakeLevel::Normal),
            ConsentScope::Space(SpaceId::from_bytes([1; 16])),
            Some(Timestamp::from_millis(1000)),
            false,
            None,
            None,
        )
        .unwrap(),
    ] {
        assert!(validate_narrowing(&capped, &manifest(2, vec![replacement])).is_err());
    }
    assert!(
        validate_narrowing(
            &capped,
            &manifest(
                2,
                vec![rule(
                    ConsentSubject::Anyone,
                    ConsentDecision::Ask,
                    Some(WakeLevel::None),
                    1000
                )]
            )
        )
        .is_ok()
    );
}

/// A backed-up ask is stricter than an allow in force, although it is no stricter than the default:
/// it takes the place of an allow it covers. Where it covers only a part, a person is asked about
/// that part, and an agent, whose default denies it, denies it. A deny that has ended asks too,
/// and one that has not ends for a person when it would have.
#[test]
fn a_restored_ask_or_ended_deny_narrows_an_allow_in_force() {
    let until = |subject, decision, expiry| {
        let (action, scope) = (ConsentAction::Contact, ConsentScope::Global);
        let expiry = Some(Timestamp::from_millis(expiry));
        ConsentRule::new(
            subject, action, decision, None, scope, expiry, false, None, None,
        )
        .unwrap()
    };
    let contact = |subject, decision| until(subject, decision, 1000);
    let [one, other] = [1, 2].map(|n| PrincipalId::from_bytes([n; 16]));
    let held = manifest(
        5,
        vec![contact(ConsentSubject::Anyone, ConsentDecision::Allow)],
    );
    let everybody = ConsentSubject::Anyone;
    let allow = ConsentResult::Allow { ceiling: None };
    let deny = ConsentResult::Deny {
        revealed_rule: None,
    };
    let first = ConsentSubject::Principal(one);
    let ask = ConsentResult::Ask;
    let (person, agent) = (PrincipalKind::Human, PrincipalKind::Agent);
    for (rule, kind, results) in [
        (
            contact(everybody, ConsentDecision::Ask),
            agent,
            [ask.clone(), ask.clone()],
        ),
        (
            contact(first.clone(), ConsentDecision::Ask),
            agent,
            [deny.clone(), allow.clone()],
        ),
        (
            contact(first.clone(), ConsentDecision::Ask),
            person,
            [ask.clone(), allow.clone()],
        ),
        (
            until(first.clone(), ConsentDecision::Deny, 5),
            person,
            [ask, allow.clone()],
        ),
        (contact(first, ConsentDecision::Deny), person, [deny, allow]),
    ] {
        let backed_up = manifest(3, vec![rule.clone()]);
        let now = Timestamp::from_millis(10);
        let restored = restrictions_of(Some(&held), &backed_up, kind, 0, now)
            .unwrap()
            .unwrap();
        let ends = |rule: &ConsentRule| {
            rule.decision() == ConsentDecision::Deny && rule.expiry().is_none()
        };
        assert!(kind == agent || !restored.rules.iter().any(ends));
        for (sender, expected) in [one, other].into_iter().zip(results) {
            let world = ConsentWorld {
                sender: Some(sender),
                ..Default::default()
            };
            let action = ConsentAction::Contact;
            let result =
                evaluate_private_consent(now, Some(&restored), action, &world, person, None);
            assert_eq!(result, expected);
        }
    }
}

#[test]
fn shortened_allow_ceiling_lapses_to_ask() {
    let base = manifest(
        1,
        vec![rule(
            ConsentSubject::Anyone,
            ConsentDecision::Allow,
            Some(WakeLevel::Normal),
            1000,
        )],
    );
    let short = manifest(
        2,
        vec![rule(
            ConsentSubject::Anyone,
            ConsentDecision::Allow,
            Some(WakeLevel::Normal),
            100,
        )],
    );
    assert!(validate_narrowing(&base, &short).is_ok());
    assert_eq!(
        evaluate_private_consent(
            Timestamp::from_millis(101),
            Some(&short),
            ConsentAction::Wake,
            &ConsentWorld::default(),
            PrincipalKind::Human,
            None
        ),
        ConsentResult::Ask
    );
}

#[test]
fn concurrent_tightenings_keep_both_overlapping_rules() {
    let role = ConsentSubject::Role {
        space: SpaceId::from_bytes([1; 16]),
        role: "r".into(),
    };
    let base = manifest(
        1,
        vec![
            rule(ConsentSubject::Anyone, ConsentDecision::Allow, None, 1000),
            rule(role.clone(), ConsentDecision::Allow, None, 1000),
        ],
    );
    let left = manifest(
        2,
        vec![
            base.rules[0].clone(),
            rule(role, ConsentDecision::Ask, None, 1000),
        ],
    );
    let right = manifest(
        2,
        vec![
            rule(ConsentSubject::Anyone, ConsentDecision::Ask, None, 1000),
            base.rules[1].clone(),
        ],
    );
    let merged = merge_narrowings(&base, &left, &right).unwrap();
    assert_eq!(
        evaluate_private_consent(
            Timestamp::from_millis(1),
            Some(&merged),
            ConsentAction::Wake,
            &ConsentWorld::default(),
            PrincipalKind::Human,
            None
        ),
        ConsentResult::Ask
    );
}

use proptest::prelude::*;

fn subject(n: u8) -> ConsentSubject {
    match n % 7 {
        0 => ConsentSubject::Anyone,
        1 => ConsentSubject::Unknown,
        2 => ConsentSubject::ViaBridge,
        3 => ConsentSubject::Org(rtk_types::OrgId::from_bytes([1; 16])),
        4 => ConsentSubject::Role {
            space: SpaceId::from_bytes([1; 16]),
            role: "r".into(),
        },
        n => ConsentSubject::Principal(PrincipalId::from_bytes([n - 4; 16])),
    }
}
fn scope(n: u8) -> ConsentScope {
    match n % 3 {
        0 => ConsentScope::Global,
        1 => ConsentScope::Space(SpaceId::from_bytes([1; 16])),
        _ => ConsentScope::Thread(
            SpaceId::from_bytes([1; 16]),
            rtk_types::ThreadId::from_bytes([1; 16]),
        ),
    }
}
fn ceiling(n: u8) -> Option<WakeLevel> {
    [
        None,
        Some(WakeLevel::None),
        Some(WakeLevel::Normal),
        Some(WakeLevel::Urgent),
        Some(WakeLevel::Interrupt),
    ][usize::from(n % 5)]
}
fn generated_rule() -> impl Strategy<Value = ConsentRule> {
    (
        0u8..7,
        0u8..3,
        0u8..3,
        0u8..5,
        0u8..3,
        1u64..4,
        any::<bool>(),
    )
        .prop_map(|(s, a, d, c, sc, e, reveal)| {
            ConsentRule::new(
                subject(s),
                [
                    ConsentAction::Contact,
                    ConsentAction::Wake,
                    ConsentAction::Mention,
                ][usize::from(a)],
                [
                    ConsentDecision::Allow,
                    ConsentDecision::Ask,
                    ConsentDecision::Deny,
                ][usize::from(d)],
                ceiling(c),
                scope(sc),
                Some(Timestamp::from_millis(e * 100)),
                reveal,
                None,
                None,
            )
            .unwrap()
        })
}
fn mutation(base: &ConsentManifest, choices: &[u8]) -> ConsentManifest {
    let mut narrowed = manifest(
        2,
        base.rules
            .iter()
            .enumerate()
            .map(|(i, r)| {
                let c = choices.get(i).copied().unwrap_or(0);
                let mut next_subject = r.subject().clone();
                let mut decision = r.decision();
                let mut cap = r.ceiling();
                let mut next_scope = r.scope();
                let mut expiry = r.expiry();
                // Construct the closed monotone kinds from §12.9 without asking the validator
                // which changes to generate. Capped rules and restrictions keep their domain.
                let can_restrict_domain = decision == ConsentDecision::Allow && cap.is_none();
                match c % 7 {
                    1 if decision == ConsentDecision::Allow => decision = ConsentDecision::Ask,
                    2 => decision = ConsentDecision::Deny,
                    3 => {
                        cap = match (cap, ceiling(c / 7)) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (a, b) => a.or(b),
                        };
                    }
                    4 if can_restrict_domain && next_subject == ConsentSubject::Anyone => {
                        next_subject = subject(c / 7);
                    }
                    5 if can_restrict_domain => {
                        next_scope = match (next_scope, scope(c / 7)) {
                            (ConsentScope::Global, new) => new,
                            (ConsentScope::Space(old), ConsentScope::Thread(new, thread))
                                if old == new =>
                            {
                                ConsentScope::Thread(new, thread)
                            }
                            (old, _) => old,
                        };
                    }
                    6 if decision == ConsentDecision::Allow => {
                        expiry = Some(Timestamp::from_millis(50));
                    }
                    _ => {}
                }
                ConsentRule::new(
                    next_subject,
                    r.action(),
                    decision,
                    cap,
                    next_scope,
                    expiry,
                    r.reveal(),
                    None,
                    None,
                )
                .unwrap()
            })
            .collect(),
    );
    let extra = choices.last().copied().unwrap_or(0);
    if extra % 3 == 0 {
        narrowed.rules.push(
            ConsentRule::new(
                subject(extra / 3),
                [
                    ConsentAction::Contact,
                    ConsentAction::Wake,
                    ConsentAction::Mention,
                ][usize::from((extra / 3) % 3)],
                ConsentDecision::Deny,
                None,
                scope(extra / 7),
                Some(Timestamp::from_millis(150)),
                extra % 2 == 0,
                None,
                None,
            )
            .unwrap(),
        );
    }
    for index in (1..narrowed.rules.len()).rev() {
        let choice = usize::from(choices.get(index).copied().unwrap_or(0));
        narrowed.rules.swap(index, choice % (index + 1));
    }
    narrowed
}

fn evaluations(m: &ConsentManifest) -> Vec<ConsentResult> {
    let mut results = Vec::new();
    for i in 0u8..32 {
        let world = ConsentWorld {
            sender: (i % 4 != 0).then_some(PrincipalId::from_bytes([i % 4; 16])),
            unknown_sender: i % 4 == 0,
            sender_org: (i & 4 != 0).then_some(rtk_types::OrgId::from_bytes([1; 16])),
            via_bridge: i & 8 != 0,
            sender_roles: if i & 16 != 0 {
                [(SpaceId::from_bytes([1; 16]), "r".into())]
                    .into_iter()
                    .collect()
            } else {
                Default::default()
            },
            space: (i % 3 != 0).then_some(SpaceId::from_bytes([1; 16])),
            thread: (i % 3 == 2).then_some(rtk_types::ThreadId::from_bytes([1; 16])),
            ..Default::default()
        };
        for time in [0, 51, 101, 201, 301] {
            for action in [
                ConsentAction::Contact,
                ConsentAction::Wake,
                ConsentAction::Mention,
            ] {
                for kind in [PrincipalKind::Human, PrincipalKind::Agent] {
                    results.push(evaluate_private_consent(
                        Timestamp::from_millis(time),
                        Some(m),
                        action,
                        &world,
                        kind,
                        None,
                    ));
                }
            }
        }
    }
    results
}
fn subset(new: &[ConsentResult], old: &[ConsentResult]) -> bool {
    new.iter().zip(old).all(|(n, o)| match (n, o) {
        (ConsentResult::Allow { ceiling: n }, ConsentResult::Allow { ceiling: o }) => {
            o.is_none() || n.is_some_and(|n| Some(n) <= *o)
        }
        (ConsentResult::Allow { .. }, _) => false,
        _ => true,
    })
}
proptest! {
    /// What a backup's manifest restores (§7.9, §12.9) never lets through what the manifest in
    /// force, or the default without one, would stop, nor what the backup's denies and asks stop
    /// where the default would not. Restored again, it changes nothing.
    #[test]
    fn restored_restrictions_allow_nothing_that_was_not_allowed(backed_up in prop::collection::vec(generated_rule(), 0..6), held in prop::option::of(prop::collection::vec(generated_rule(), 0..6)), seen in 0u64..5, human in any::<bool>()) {
        let kind = if human { PrincipalKind::Human } else { PrincipalKind::Agent };
        let backed_up = manifest(3, backed_up);
        let held = held.map(|rules| manifest(2, rules));
        let epoch = Timestamp::UNIX_EPOCH;
        let restored = restrictions_of(held.as_ref(), &backed_up, kind, seen, epoch).unwrap();
        if let Some(restored) = &restored {
            prop_assert!(restored.version > backed_up.version.max(seen));
        }
        let empty = manifest(1, Vec::new());
        let after = restored.as_ref().or(held.as_ref()).unwrap();
        let again = restrictions_of(Some(after), &backed_up, kind, seen, epoch).unwrap();
        prop_assert_eq!(again, None);
        let in_force = evaluations(held.as_ref().unwrap_or(&empty));
        let mut refused = backed_up;
        refused.rules.retain(|rule| rule.decision() != ConsentDecision::Allow);
        let refused = evaluations(&refused);
        let result = evaluations(after);
        prop_assert!(subset(&result, &in_force), "{:?}", after);
        let deny = |result: &ConsentResult| matches!(result, ConsentResult::Deny { .. });
        let allow = |result: &ConsentResult| matches!(result, ConsentResult::Allow { .. });
        for ((before, result), default) in refused.iter().zip(&result).zip(&evaluations(&empty)) {
            prop_assert!(deny(result) || !deny(before) || deny(default), "{:?}", after);
            prop_assert!(!allow(result) || allow(before) || !allow(default), "{:?}", after);
        }
    }
    #[test]
    fn generated_narrowings_never_expand_authority(rules in prop::collection::vec(generated_rule(), 1..6), choices in prop::collection::vec(any::<u8>(), 6)) {
        let base = manifest(1, rules);
        let narrowed = mutation(&base, &choices);
        prop_assert!(validate_narrowing(&base, &narrowed).is_ok(), "valid narrowing rejected: base={:?} narrowed={:?}", base, narrowed);
        prop_assert!(subset(&evaluations(&narrowed), &evaluations(&base)), "base={:?} narrowed={:?}", base, narrowed);
    }
    #[test]
    fn generated_evaluation_order_is_irrelevant(rules in prop::collection::vec(generated_rule(), 1..8), rotation in any::<usize>()) {
        let mut permuted = manifest(1, rules.clone());
        let len = permuted.rules.len();
        permuted.rules.rotate_left(rotation % len);
        permuted.rules.reverse();
        prop_assert!(evaluations(&manifest(1, rules)) == evaluations(&permuted));
    }
    #[test]
    fn generated_merges_are_subsets_and_form_a_semilattice(rules in prop::collection::vec(generated_rule(), 1..6), a in prop::collection::vec(any::<u8>(), 6), b in prop::collection::vec(any::<u8>(), 6), c in prop::collection::vec(any::<u8>(), 6)) {
        let base = manifest(1, rules);
        let (left, right, third) = (mutation(&base, &a), mutation(&base, &b), mutation(&base, &c));
        // Each side is valid by construction. A refusal is a defect, never a discarded case.
        for side in [&left, &right, &third] {
            prop_assert!(validate_narrowing(&base, side).is_ok(), "valid narrowing rejected: base={:?} side={:?}", base, side);
        }
        // Identity-less manifests make merging partial: ambiguous matches must return CAS,
        // not an allowance or a fabricated bottom manifest. Check every successful merge's
        // subset contract; algebraic equality applies whenever both expressions are defined.
        let checked_merge = |left: &ConsentManifest, right: &ConsentManifest| {
            match merge_narrowings(&base, left, right) {
                Ok(merged) => {
                    prop_assert!(validate_narrowing(&base, &merged).is_ok(), "merged narrowing is invalid: base={:?} merged={:?}", base, merged);
                    let results = evaluations(&merged);
                    prop_assert!(subset(&results, &evaluations(left)) && subset(&results, &evaluations(right)), "base={:?} left={:?} right={:?} merged={:?}", base, left, right, merged);
                    Ok(Some(merged))
                }
                Err(error) => {
                    prop_assert_eq!(error, PolicyError::CasConflict);
                    prop_assert!(liveness::forced_elementwise_merge(&base, left, right).is_none(),
                        "forced, combinable narrowings must merge: base={:?} left={:?} right={:?}", base, left, right);
                    Ok(None)
                }
            }
        };
        let merged = checked_merge(&left, &right)?;
        let reverse = checked_merge(&right, &left)?;
        prop_assert_eq!(merged.is_some(), reverse.is_some());
        if let (Some(merged), Some(reverse)) = (&merged, reverse) {
            prop_assert_eq!(evaluations(merged), evaluations(&reverse));
        }
        for side in [&left, &right, &third] {
            let idem = checked_merge(side, side)?;
            prop_assert!(idem.is_some(), "accepted narrowing must merge with itself: {:?}", side);
            prop_assert_eq!(evaluations(side), evaluations(&idem.unwrap()));
        }
        let assoc_left = match merged {
            Some(merged) => checked_merge(&merged, &third)?,
            None => None,
        };
        let assoc_right = match checked_merge(&right, &third)? {
            Some(inner) => checked_merge(&left, &inner)?,
            None => None,
        };
        if let (Some(assoc_left), Some(assoc_right)) = (assoc_left, assoc_right) {
            let assoc_left = evaluations(&assoc_left);
            let assoc_right = evaluations(&assoc_right);
            prop_assert_eq!(assoc_left, assoc_right, "associativity: {:?}, {:?}, {:?}", left, right, third);
        }
    }

    #[test]
    fn unambiguous_rule_merges_always_form_a_semilattice(changes in prop::collection::vec((0u8..5, 1u64..301, 0u8..5, 1u64..301, 0u8..5, 1u64..301), 1..4), temporary_denies in any::<bool>(), reverse in any::<bool>()) {
        // Forced pairings must succeed, including acceptance 46 beside temporary same-key
        // denies. This checks over-refusal as well as the partial merge's safety properties.
        let build = |column| {
            let mut rules = Vec::new();
            for (i, &(a, ae, b, be, c, ce)) in changes.iter().enumerate() {
                let (cap, expiry) = match column {
                    1 => (ceiling(a), ae),
                    2 => (ceiling(b), be),
                    3 => (ceiling(c), ce),
                    _ => (None, 300),
                };
                let subject = ConsentSubject::Principal(PrincipalId::from_bytes([i as u8 + 1; 16]));
                let cap = if temporary_denies { Some(cap.unwrap_or(WakeLevel::Interrupt)) } else { cap };
                rules.push(rule(subject.clone(), ConsentDecision::Allow, cap, expiry));
                if temporary_denies {
                    rules.push(rule(subject, ConsentDecision::Deny, None, 150));
                }
            }
            if column != 0 {
                rules.push(rule(ConsentSubject::Principal(PrincipalId::from_bytes([column + 10; 16])), ConsentDecision::Deny, None, 200));
            }
            if reverse { rules.reverse(); }
            manifest(if column == 0 { 1 } else { 2 }, rules)
        };
        let (base, left, right, third) = (build(0), build(1), build(2), build(3));
        let merged = merge_narrowings(&base, &left, &right).unwrap();
        for deny in left.rules.iter().chain(&right.rules).filter(|rule| rule.decision() == ConsentDecision::Deny) {
            prop_assert!(merged.rules.contains(deny), "merged manifest lost an input deny");
        }
        for (i, &(a, ae, b, be, _, _)) in changes.iter().enumerate() {
            let cap = match (ceiling(a), ceiling(b)) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let cap = if temporary_denies { Some(cap.unwrap_or(WakeLevel::Interrupt)) } else { cap };
            let expected = rule(ConsentSubject::Principal(PrincipalId::from_bytes([i as u8 + 1; 16])), ConsentDecision::Allow, cap, ae.min(be));
            prop_assert!(merged.rules.contains(&expected), "merge must take the minimum ceiling and expiry");
        }
        let results = evaluations(&merged);
        prop_assert!(subset(&results, &evaluations(&left)) && subset(&results, &evaluations(&right)));
        prop_assert_eq!(&results, &evaluations(&merge_narrowings(&base, &right, &left).unwrap()));
        prop_assert_eq!(evaluations(&left), evaluations(&merge_narrowings(&base, &left, &left).unwrap()));
        let assoc_left = merge_narrowings(&base, &merged, &third).unwrap();
        let assoc_right = merge_narrowings(&base, &left, &merge_narrowings(&base, &right, &third).unwrap()).unwrap();
        prop_assert_eq!(evaluations(&assoc_left), evaluations(&assoc_right));
    }
}
