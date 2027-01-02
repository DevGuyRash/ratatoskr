//! The normative wording of PRD §20 and its rule that an answer names what it does not know.
use rtk_labels::ux::*;
use rtk_labels::{QuestionId, SecurityAnswer, TypedAnswer};
use rtk_types::{ControllerSeparation, DeviceId, OrgId, PrincipalId, SpaceId, Timestamp};

fn principal(byte: u8) -> PrincipalId {
    PrincipalId::from_bytes([byte; 16])
}
fn event(event: MembershipEvent) -> String {
    SecurityAnswer::membership(MembershipAnswer {
        principal: principal(1),
        device: DeviceId::from_bytes([2; 16]),
        event,
        at: Timestamp::from_millis(5),
    })
    .text()
    .to_owned()
}

#[test]
fn the_four_membership_events_have_their_own_wording() {
    let approver = DeviceId::from_bytes([3; 16]);
    let org = OrgId::from_bytes([4; 16]);
    assert_eq!(event(MembershipEvent::NewPrincipal), "new principal");
    assert_eq!(
        event(MembershipEvent::NewDevice {
            approved_by: approver
        }),
        format!("new device (approved by {approver})")
    );
    assert_eq!(
        event(MembershipEvent::RecoveredWithRecoveryKey),
        "recovered with recovery key"
    );
    assert_eq!(
        event(MembershipEvent::IdentityReissued { org }),
        format!("identity re-issued by {org}, no continuity")
    );
}

#[test]
fn only_a_locked_pair_is_called_locked_and_a_bridged_pair_is_never_called_direct() {
    let peer = principal(7);
    let text = |answer| SecurityAnswer::conversation(answer).text().to_owned();
    assert_eq!(
        text(ConversationAnswer::Direct { peer }),
        format!("locked to you and {peer}")
    );
    let bridged = text(ConversationAnswer::BridgedPair {
        user: "U".into(),
        bridge: peer,
        platform: "Slack".into(),
    });
    assert_eq!(
        bridged,
        format!(
            "bridged conversation with U through {peer} on Slack; the bridge operator and Slack read everything here"
        )
    );
    assert!(!bridged.contains("direct"));
    assert!(text(ConversationAnswer::Group { members: 2 }).contains("not locked"));
}

#[test]
fn a_one_key_controller_set_and_a_shared_trust_boundary_say_so() {
    let key = |byte: u8| ControllerKeyLine {
        key: format!("{byte:02x}"),
        separation: ControllerSeparation::Cc1,
    };
    let answer = |controllers| {
        SecurityAnswer::controller(ControllerAnswer {
            controllers,
            change_threshold: 2,
            use_threshold: 1,
            pending: vec![],
        })
        .text()
        .to_owned()
    };
    assert_eq!(answer(vec![key(1)]), "Controller takeover: one key.");
    assert!(answer(vec![key(1), key(2)]).contains("2 of 2 keys"));
    for (separation, expected) in [
        (Some(ControllerSeparation::Cc1), Some(false)),
        (Some(ControllerSeparation::Cc2), Some(false)),
        (Some(ControllerSeparation::Cc3), Some(true)),
        (None, None),
    ] {
        let answer = SecurityAnswer::consent_self_loosening(separation);
        assert!(matches!(
            answer.answer(),
            TypedAnswer::ConsentSelfLoosening { possible, .. } if *possible == expected
        ));
    }
}

#[test]
fn an_answer_carries_what_its_driver_could_not_establish() {
    let answer = SecurityAnswer::outcome_unknown(UnknownAnswer {
        effects: vec![],
        in_progress: 1,
        unplaced: 0,
    })
    .without(["the journal of a space".to_owned()]);
    assert_eq!(answer.question(), QuestionId::Ux17);
    assert_eq!(answer.not_established(), ["the journal of a space"]);
    assert!(answer.text().contains("1 is still running"));
}

#[test]
fn an_unknown_effect_says_who_may_hold_its_answer() {
    let executor = DeviceId::from_bytes([7; 16]);
    let late = |call_started, held_answer, late_answer| {
        SecurityAnswer::outcome_unknown(UnknownAnswer {
            effects: vec![UnknownEffect {
                space: SpaceId::from_bytes([1; 16]),
                request: rtk_types::RequestId::from_bytes([2; 16]),
                operation: "egress:deliver".into(),
                attempt: Some(rtk_types::AttemptId::from_bytes([3; 16])),
                effect_class: None,
                executor: Some(executor),
                attempted_at: None,
                evidence_gap: false,
                call_started,
                held_answer,
                late_answer,
                may_reconcile: true,
            }],
            in_progress: 0,
            unplaced: 0,
        })
        .text()
        .to_owned()
    };
    let text = |call_started, held_answer| late(call_started, held_answer, None);
    let told = late(
        None,
        None,
        Some(LateAnswer {
            device: executor,
            told_at: rtk_types::Timestamp::from_millis(0),
            status: Some(201),
            text: Some("from outside".into()),
        }),
    );
    assert!(told.contains(&executor.to_string()), "{told}");
    assert!(told.contains("status 201"), "{told}");
    assert!(told.contains("evidence, not a result"), "{told}");
    assert!(!told.contains("from outside"), "{told}");
    let elsewhere = text(None, None);
    assert!(elsewhere.contains(&executor.to_string()), "{elsewhere}");
    assert!(elsewhere.contains("before you decide"), "{elsewhere}");
    let done = text(Some(true), Some(HeldAnswer::Done));
    assert!(done.contains("told that it was done"), "{done}");
    let refused = text(Some(true), Some(HeldAnswer::Refused));
    assert!(refused.contains("told that it was refused"), "{refused}");
    let own = text(Some(true), None);
    assert!(!own.contains("before you decide"), "{own}");
}

#[test]
fn a_growth_under_hold_says_what_changed_and_that_silence_is_no() {
    let answer = SecurityAnswer::pre_send(PreSendAnswer {
        space: SpaceId::from_bytes([1; 16]),
        changes: vec!["Device D joined.".into()],
        paused: true,
        proposals: vec![],
        bridges: vec!["the Slack bridge".into()],
    });
    assert_eq!(
        answer.text(),
        "Device D joined.\nMay your own messages cross the Slack bridge? Silence means no.\nSending is paused until you confirm this."
    );
}

#[test]
fn a_principal_without_a_usable_recovery_code_is_told_that_its_devices_are_everything() {
    let answer = |recovery_signer: Option<&str>, code_unreleased| {
        SecurityAnswer::loss(LossAnswer {
            recovery_signer: recovery_signer.map(Into::into),
            code_unreleased,
            live_devices: vec![DeviceId::from_bytes([1; 16])],
            lost: vec!["2 encrypted spaces".into()],
        })
        .text()
        .to_owned()
    };
    assert!(answer(None, false).contains("losing every device is enough"));
    assert!(answer(Some("ab"), true).contains("still only on this device"));
    let kept = answer(Some("ab"), false);
    assert!(kept.starts_with(&recovery_loss("the recovery code")));
    assert!(!kept.contains("is enough"));
    assert!(kept.ends_with("- 2 encrypted spaces"));
}

#[test]
fn a_guarantee_is_in_force_only_when_every_condition_was_checked() {
    use rtk_labels::guarantees::{Bounds, ConditionId, evaluate};
    use std::collections::BTreeSet;
    let line = |unmet: BTreeSet<ConditionId>, checked: &[&str]| {
        let view = evaluate("burn-and-expiry", &Bounds::ok(), &unmet, None).unwrap();
        let answer = SecurityAnswer::guarantee(
            &[view],
            &checked.iter().map(|name| (*name).to_owned()).collect(),
        );
        if checked.is_empty() {
            assert!(
                answer
                    .text()
                    .contains("endpoints sync within the configured freshness bound")
            );
        }
        let TypedAnswer::Guarantee(answer) = answer.answer() else {
            panic!("UX-18")
        };
        answer.guarantees[0].clone()
    };
    let condition = "endpoints sync within the configured freshness bound";
    let unchecked = line(BTreeSet::new(), &[]);
    assert_eq!(unchecked.in_force, None);
    assert_eq!(unchecked.unchecked, [condition]);
    let failed = line(
        BTreeSet::from([ConditionId::Parameter(
            rtk_types::Param::BurnSyncMaxStaleness,
        )]),
        &[condition],
    );
    assert_eq!(failed.in_force, Some(false));
    assert!(failed.unavailable.unwrap().contains(condition));
}

/// What a person reads is the text, so it says what the typed answer has.
#[test]
fn the_text_of_a_consent_answer_names_expiry_host_disclosure_and_bridges() {
    let rule = |expiry, expired, disclosed_to_host| ConsentLine {
        rule: 0,
        who: "anyone".into(),
        what: "waking me".into(),
        decision: "allow".into(),
        scope: "everywhere".into(),
        expiry,
        expired,
        disclosed_to_host,
        grows_with_membership: false,
        older_than_30_days: None,
    };
    let answer = |rules, told_before, bridge_opt_ins| {
        SecurityAnswer::consent(ConsentAnswer {
            manifest_version: Some(3),
            rules,
            told_before,
            bridge_opt_ins,
            controller_separation: None,
        })
        .text()
        .to_owned()
    };
    // 2024-02-29T12:30:59Z and 2023-12-31T23:59:00Z.
    let leap = Some(Timestamp::from_millis(1_709_209_859_000));
    let eve = Some(Timestamp::from_millis(1_704_067_140_000));
    assert_eq!(
        answer(
            vec![rule(leap, false, true), rule(eve, true, false)],
            vec![rule(None, false, false).text()],
            vec!["Slack bridges operated by Example".into()]
        ),
        "allow waking me for anyone everywhere (until 2024-02-29 12:30 UTC) (disclosed to host)\n\
         allow waking me for anyone everywhere (expired 2023-12-31 23:59 UTC)\n\
         The host still knows these rules, which you have changed since: \
         allow waking me for anyone everywhere (no expiry)\n\
         Your messages may cross: Slack bridges operated by Example"
    );
    assert!(answer(vec![rule(None, false, false)], vec![], vec![]).ends_with("no bridge."));
}

#[test]
fn every_catalog_condition_distinguishes_missing_failure_and_success() {
    use rtk_labels::guarantees::{Observations, catalog};
    for entry in catalog() {
        assert!(!entry.conditions.is_empty());
        let mut facts = Observations::default();
        let missing = facts.view(entry.id, None).unwrap();
        let permanent = matches!(
            entry.assurance,
            rtk_labels::AssuranceLevel::Advisory | rtk_labels::AssuranceLevel::NotProvided
        );
        assert_eq!(missing.assurance, permanent.then_some(entry.assurance));
        let answer = SecurityAnswer::guarantee(std::slice::from_ref(&missing), &Default::default());
        let TypedAnswer::Guarantee(lines) = answer.answer() else {
            panic!("UX-18")
        };
        assert_eq!(lines.guarantees[0].in_force, None);
        assert_eq!(
            lines.guarantees[0].assurance,
            permanent.then(|| entry.assurance.to_string())
        );
        assert!(missing.record.conditions.iter().all(|c| c.holds.is_none()));
        assert_eq!(
            missing.record.conditions.len(),
            entry.conditions.len() + entry.bounds.len()
        );
        for condition in missing.record.conditions {
            assert_eq!(condition.holds, None, "{}", entry.id);
            for holds in [false, true] {
                if let rtk_labels::ConditionId::Parameter(p) = condition.id
                    && condition.name.starts_with("bound:")
                {
                    facts.parameters.insert(p, holds);
                } else {
                    facts.conditions.insert(condition.name.clone(), holds);
                }
                let view = facts.view(entry.id, None).unwrap();
                assert_eq!(
                    view.unavailable
                        .as_ref()
                        .is_some_and(|r| r.reason.starts_with("condition unmet")
                            || r.reason.starts_with("bound-violated")),
                    !holds,
                    "{} {}",
                    entry.id,
                    condition.name
                );
                assert_eq!(
                    view.record
                        .conditions
                        .iter()
                        .find(|c| c.name == condition.name)
                        .unwrap()
                        .holds,
                    Some(holds)
                );
            }
            facts = Observations::default();
        }
    }
}

#[test]
fn a_condition_nobody_can_see_says_why_and_never_holds_a_guarantee() {
    use rtk_labels::basis::{Basis, KEY_UNCOMPROMISED, UNOBSERVABLE};
    use rtk_labels::guarantees::{Observations, catalog};
    for (name, why) in UNOBSERVABLE {
        let entry = catalog()
            .find(|entry| entry.conditions.contains(name))
            .unwrap_or_else(|| panic!("no guarantee depends on {name}"));
        let view = Observations::default().view(entry.id, None).unwrap();
        let condition = view
            .record
            .conditions
            .iter()
            .find(|condition| condition.name == *name)
            .unwrap();
        let basis = condition.basis.as_ref().unwrap();
        assert_eq!(condition.holds, None, "{name}");
        assert!(!basis.observable, "{name}");
        assert_eq!(basis.seen, *why);
        let answer = SecurityAnswer::guarantee(std::slice::from_ref(&view), &Default::default());
        assert!(answer.text().contains("cannot be observed"), "{name}");
        assert!(answer.text().contains(why), "{name}");
    }

    // What was seen to go wrong still fails it, with its own reason.
    let mut facts = Observations::default();
    facts.observe(KEY_UNCOMPROMISED, false, Basis::now("a device was revoked"));
    let view = facts.view("authenticity", None).unwrap();
    assert!(view.is_unavailable());
    let checked = [KEY_UNCOMPROMISED.to_owned()].into();
    let answer = SecurityAnswer::guarantee(&[view], &checked);
    assert!(
        answer
            .text()
            .contains("does not hold (a device was revoked)")
    );
}

/// §20: who hears that nothing vouches for a space, or that two views conflict, hears what to do.
#[test]
fn a_verification_that_does_not_hold_says_what_to_do_next() {
    let text = |state| {
        let stopped = state == VerificationState::Contradicted;
        SecurityAnswer::verification(VerificationAnswer {
            state,
            last_verified: None,
            sending_stopped: stopped,
            automation_paused: stopped,
        })
        .text()
        .to_owned()
    };
    for state in [VerificationState::Missing, VerificationState::Stale] {
        assert!(text(state).contains("`rtk checkpoint "), "{}", text(state));
    }
    let contradicted = text(VerificationState::Contradicted);
    assert!(
        contradicted.contains("`rtk space recovery SPACE`"),
        "{contradicted}"
    );
    assert!(!text(VerificationState::Verified).contains("`rtk "));
}

#[test]
fn the_handle_warns_of_an_echo_beyond_the_page_and_names_the_next_read() {
    let handle = rtk_types::SecretHandleId::from_bytes([8; 16]);
    let answer = SecurityAnswer::secret(SecretAnswer {
        handle,
        mode: "S2Bound".into(),
        custodian_class: rtk_types::CustodianClass::Sc2,
        attested: false,
        uses: vec![],
        bits_spent: 1.0,
        bits_remaining: 2.0,
        lifetime_cap: 3,
        leak_ledger: String::new(),
        statements: vec![],
        use_ledger: vec![],
        ledger_next: Some(57),
        echoed: true,
        revoked: false,
        evidence: rtk_types::EvidenceStatus::Unreviewed,
    });
    assert!(answer.text().contains("recorded an echo"));
    assert!(
        answer
            .text()
            .contains(&format!("rtk explain secret {handle}@57"))
    );
}
