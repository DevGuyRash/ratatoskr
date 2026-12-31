mod common;
use common::*;
use rtk_explain::explain::Denial;
use rtk_explain::{SnapshotId, consent::ConsentView, explain::*};
use rtk_proto::*;
use rtk_types::*;
use std::collections::BTreeMap;

fn message() -> MessageRef {
    MessageRef {
        space: SpaceId::from_bytes([1; 16]),
        seq: Seq(9),
        header_digest: HeaderDigest::from_bytes([9; 32]),
    }
}
fn attempt() -> AttemptTrace {
    AttemptTrace {
        position: Seq(7),
        record: AttemptRecord {
            attempt_id: AttemptId::from_bytes([1; 16]),
            effect_id: EffectId::from_bytes([2; 32]),
            request_id: RequestId::from_bytes([3; 16]),
            claim_generation: Generation(1),
            effect_class: EffectClass::E3,
            executor: DeviceId::from_bytes([4; 16]),
            time: now(),
            disclosure_ref: None,
            args_commitment: ArgsCommitment([5; 32]),
        },
        stance: E3Stance::AtMostOnce,
        outcome: None,
        recovery: Some(Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap),
        }),
        reconciliation: None,
        duplicates: 0,
    }
}
fn disclosure() -> DisclosureReport {
    DisclosureReport {
        intent: DisclosureIntent {
            webhook: None,
            ledger_id: LedgerId::from_bytes([1; 16]),
            attempt_id: attempt().record.attempt_id,
            space: message().space,
            object: DisclosedObject::Message(message()),
            path: DisclosurePath::Webhook,
            recipient_class: RecipientClass::NamedSink,
            host_operated: true,
            actor: DeviceId::from_bytes([4; 16]),
            time: now(),
            expiry: None,
        },
        state: DisclosureState::Possible,
        destination: rtk_labels::DetailView::Full(rtk_labels::ledger::SinkDetail {
            identity: "published sink".into(),
            url: "https://sink.example/".into(),
        }),
        revoked_at: None,
    }
}
fn registration() -> RegistrationReport {
    RegistrationReport {
        state: RegistrationState::Live,
        declared_at: Some(Seq(3)),
        declaration: vec![],
        readers: vec![RecipientClass::NamedSink],
        deliveries: vec![DeliveryObservation {
            at: now(),
            attempt: Some(attempt().record.attempt_id),
            outcome: Outcome::OutcomeUnknown {
                reason: Some(UnknownReason::EvidenceGap),
            },
        }],
        notices: vec![],
        redemptions: [(CoarseIpClass::Public, 3)].into(),
        ledger: vec![disclosure()],
        last_attempt: Some(attempt()),
        revoked_at: None,
        expiry: None,
    }
}
fn guarantee(id: &str) -> rtk_labels::GuaranteeView {
    rtk_labels::guarantees::evaluate(id, &rtk_labels::Bounds::ok(), &Default::default(), None)
        .unwrap()
}
fn secret() -> SecretReport {
    let handle = SecretHandle::new(
        SecretHandleId::from_bytes([1; 16]),
        "deployment credential".into(),
        SecretKind::Token,
        vec![HandleUse {
            name: "http-header".into(),
            class: UseClass::Mediated(MraClass::Mra4),
            enforcement: EnforcementClass::X2,
        }],
        Some(3),
        Timestamp::from_millis(9000),
        vec![],
    );
    SecretReport {
        policy: SecretPolicy {
            generation: Generation(1),
            expiry: handle.expiry(),
            allowed_uses: handle.uses().to_vec(),
            destinations: vec![],
            relay_to: [principal(2)].into(),
            max_relay_depth: 1,
            reveal: RevealPolicy::Never,
        },
        handle,
        mode: rtk_explain::preflight::SecretMode::S2Contained,
        budget: SecretBudget {
            mode: SecretBudgetMode::Partitioned,
            count: Some(5),
            spent: 2,
            remaining_as_of: now(),
            rates: vec![],
            aggregate_rate: None,
        },
        uses: vec![SecretUse {
            at: now(),
            class: UseClass::Mediated(MraClass::Mra4),
            destination: Some(rtk_labels::inventory::DestinationId([1; 16])),
            destination_label: "authorized destination".into(),
            charge: UseCharge::Slice {
                id: [2; 16],
                ordinal: 2,
            },
            outcome: UseOutcome::Reported(Outcome::OutcomeUnknown { reason: None }),
            reveal_equivalent: true,
            attempt: Some(attempt().record.attempt_id),
        }],
        relays: vec![SecretRelay {
            to: principal(2),
            at: now(),
            transferred_uses: Some(1),
            depth: 1,
        }],
        creation: CreationPath::ImportFromDevice,
        importer: principal(1),
        echoes: vec![EchoRecord {
            at: now(),
            attempt: None,
        }],
        containment: guarantee("secrets-containment"),
        opacity: vec![guarantee("secrets-opacity-pass-through")],
        use_policy_and_pinning: guarantee("secrets-use-policy-and-destination-pinning"),
        budget_guarantee: guarantee("secrets-budgets"),
    }
}
fn controller() -> ControllerReport {
    let mut rng = rtk_crypto::SeededRng::from_seed([3; 32]);
    let key = KeyMaterial::Ed25519(
        rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Controller)
            .verifying_key(),
    );
    let set = ControllerSet::new(3, vec![key.clone()], 1, 1).unwrap();
    let mut report = ControllerReport::new(
        principal(1),
        &set,
        &[rtk_identity::ControllerKeyInfo {
            key,
            separation: ControllerSeparation::Cc2,
            on_agent_host: false,
        }],
    )
    .unwrap();
    report.pending.push(rtk_identity::PendingChange {
        principal: principal(1),
        digest: [2; 32],
        base_version: 3,
        proposed_at: now(),
        window_ends: Timestamp::from_millis(9000),
        signers: vec![report.keys[0].id],
    });
    report.vetoes.push(ProposalId::from_bytes([7; 16]));
    report
}
fn revocation() -> RevocationReport {
    let mut r = RevocationReport::new(rtk_identity::RevocationRecord {
        id: RevocationId::from_bytes([1; 16]),
        target: RevocationTarget::Device {
            principal: principal(1),
            device: DeviceId::from_bytes([4; 16]),
        },
        sequenced_at: now(),
        compromised_since: Some(Timestamp::from_millis(500)),
        journal_position: Some(Seq(9)),
    })
    .unwrap();
    r.kt_position = Some(Seq(12));
    r.propagation = vec![SpacePropagation {
        space: message().space,
        remove_position: Some(Seq(14)),
        epoch: Some(3),
    }];
    r.stopped = vec![Cutoff::Sessions(DeviceId::from_bytes([4; 16]))];
    r.stops_at = vec![ExpiringCutoff {
        scope: Cutoff::Tokens(DeviceId::from_bytes([4; 16])),
        at: Timestamp::from_millis(9000),
    }];
    r.already_escaped = vec![
        Escaped::Epochs {
            space: message().space,
            first: 1,
            last: 2,
        },
        Escaped::ContainedUse(secret().handle.id()),
        Escaped::Disclosure(disclosure().intent.ledger_id),
    ];
    r.suspect_actions = vec![SuspectAction {
        proposal: ProposalId::from_bytes([7; 16]),
        sequenced_at: now(),
        compromised_since: Timestamp::from_millis(500),
        remedy: SuspectRemedy::NarrowAuthority,
    }];
    r.rotate_at_source.insert(secret().handle.id());
    r
}
fn all_items() -> Vec<Item> {
    vec![
        Item::Request(RequestReport {
            reconciliations: Vec::new(),
            possible_duplicates: 0,
            id: attempt().record.request_id,
            state: rtk_delivery::RequestState::Submitted,
            final_outcome: None,
        }),
        Item::Message(MessageReport {
            disclosures: rtk_labels::ux::DisclosureAnswer::new(&[], vec![]),
            message: message(),
            kind: Kind::Text,
            burn: HeaderBurnClass {
                triggers: BurnClass::new([]),
                hide_until_floor: false,
            },
        }),
        Item::Wake(WakeReport { message: message() }),
        Item::Revocation(revocation()),
        Item::Device(DeviceReport {
            declared: None,
            enforcement_scope: None,
            events: vec![],
            id: DeviceId::from_bytes([1; 16]),
            principal: principal(1),
            revoked_at: None,
        }),
        Item::Controller(controller()),
        Item::Key(KeyReport::native(
            controller().keys[0].id,
            vec![BindingRole::Controller],
            None,
        )),
        Item::Link(LinkReport {
            id: LinkId::from_bytes([1; 16]),
            level: LinkLevel::L1,
            verb: rtk_policy::LinkVerb::View,
            retrieval: rtk_policy::RetrievalMode::Once,
            registration: registration(),
            fetches: [(CoarseIpClass::Public, 4)].into(),
        }),
        Item::Webhook(WebhookReport {
            id: RegistrationId::from_bytes([1; 16]),
            kind: rtk_explain::preflight::WebhookKind::Egress,
            registration: registration(),
        }),
        Item::Bridge(BridgeReport {
            id: RegistrationId::from_bytes([2; 16]),
            mode: BridgeMode::Mirror,
            registration: registration(),
        }),
        Item::Notify(NotifyReport {
            id: RegistrationId::from_bytes([3; 16]),
            registration: registration(),
        }),
        Item::Secret(Box::new(secret())),
        Item::Locator(LocatorReport {
            id: LocatorId::from_bytes([1; 32]),
            target: Some(message()),
            resolution: None,
        }),
        Item::JoinRequest(JoinRequestReport {
            id: RequestId::from_bytes([6; 16]),
            requester: principal(1),
            status: JoinRequestStatus::NotAdmitted,
        }),
        Item::Consent(ConsentView::evaluate(
            principal(2),
            None,
            now(),
            ConsentAction::Contact,
            &Default::default(),
            PrincipalKind::Human,
        )),
        Item::Disclosure(disclosure()),
        Item::Bound(BoundReport::evaluate(
            Some(Param::VQuorum),
            &rtk_labels::Bounds::violated([Param::VQuorum]),
            &BTreeMap::new(),
        )),
    ]
}
fn trace() -> Trace {
    let stages = [
        Stage::Accepted,
        Stage::Sequenced,
        Stage::Delivered,
        Stage::Validated,
        Stage::Dispatched,
        Stage::Injected,
        Stage::Acknowledged,
    ];
    Trace {
        lifecycle: stages
            .into_iter()
            .map(|stage| LifecycleEvent {
                stage,
                at: now(),
                outcome: None,
            })
            .collect(),
        attempts: vec![attempt()],
        authority_generation: Some(Generation(2)),
        role_version: Some(Generation(3)),
        wake: vec![WakeTrace {
            recipient: principal(2),
            grant: rtk_wake::WakeGrant {
                requested: WakeLevel::Urgent,
                granted: WakeLevel::Normal,
                reason: Some(WakeReason::RecipientPolicy),
                coalesced: false,
                coalesced_level: None,
            },
            tier: Some(WakeTier::B),
            at: now(),
        }],
        burns: vec![BurnTrace {
            message: message(),
            at: now(),
            authorization: BurnAuthorization::Ceiling {
                policy_generation: Generation(2),
            },
            outcome: Outcome::BurnedBeforeDelivery,
        }],
        labels: Some(LabelTrace::evaluate(&snapshot())),
        ..Default::default()
    }
}
#[test]
fn all_seventeen_kinds_have_typed_traces() {
    let items = all_items();
    assert_eq!(items.len(), 17);
    let kinds: std::collections::BTreeSet<_> = items
        .iter()
        .map(|i| serde_json::to_string(&i.target().kind()).unwrap())
        .collect();
    assert_eq!(kinds.len(), 17);
    for item in items {
        let report = assemble(
            SnapshotId([1; 32]),
            now(),
            Visibility::Object,
            &item,
            &trace(),
        )
        .unwrap();
        assert_eq!(report.target(), &item.target());
        assert_eq!(report.trace().lifecycle.len(), 7);
        let diagram = rtk_explain::diagram::mermaid(&report).unwrap();
        assert_eq!(diagram, rtk_explain::diagram::mermaid(&report).unwrap());
        let bytes = rtk_codec::to_vec(&report).unwrap();
        assert!(!bytes.is_empty());
        let value = serde_json::to_value(&report).unwrap();
        assert!(value["detail"].is_object());
        let kind = serde_json::to_value(item.target().kind()).unwrap();
        let detail = &value["detail"][kind.as_str().unwrap()];
        match item.target().kind() {
            ExplainKind::Request => assert_eq!(
                detail["state"],
                serde_json::to_value(rtk_delivery::RequestState::Submitted).unwrap()
            ),
            ExplainKind::Message => {
                assert_eq!(detail["message"]["seq"], 9);
                assert_eq!(detail["kind"], "text");
            }
            ExplainKind::Wake => {
                assert_eq!(detail["message"]["seq"], 9);
                assert_eq!(value["trace"]["wake"][0]["grant"]["requested"], "urgent");
                assert_eq!(value["trace"]["wake"][0]["grant"]["granted"], "normal");
            }
            ExplainKind::Revocation => {
                assert_eq!(detail["record"]["journal_position"], 9);
                assert_eq!(detail["propagation"][0]["remove_position"], 14);
            }
            ExplainKind::Device => assert_eq!(
                detail["principal"],
                serde_json::to_value(principal(1)).unwrap()
            ),
            ExplainKind::Controller => {
                assert_eq!(detail["keys"].as_array().unwrap().len(), 1);
                assert_eq!(detail["use_threshold"], 1);
                assert_eq!(detail["pending"][0]["window_ends"], 9000);
            }
            ExplainKind::Key => {
                assert_eq!(
                    detail["roles"],
                    serde_json::to_value([BindingRole::Controller]).unwrap()
                );
                assert!(detail["external_status_fresh"].is_null());
            }
            ExplainKind::Link => {
                assert_eq!(detail["level"], "L1");
                assert_eq!(detail["fetches"]["public"], 4);
            }
            ExplainKind::Webhook => assert_eq!(detail["kind"], "egress"),
            ExplainKind::Bridge => assert_eq!(detail["mode"], "mirror"),
            ExplainKind::Notify => assert_eq!(
                detail["registration"]["readers"],
                serde_json::json!(["named-sink"])
            ),
            ExplainKind::Secret => {
                assert_eq!(detail["budget"]["mode"], "partitioned");
                assert_eq!(detail["budget"]["spent"], 2);
                assert_eq!(detail["uses"][0]["reveal_equivalent"], true);
            }
            ExplainKind::Locator => assert_eq!(detail["target"]["seq"], 9),
            ExplainKind::JoinRequest => assert_eq!(detail["status"], "not-admitted"),
            ExplainKind::Consent => {
                assert_eq!(detail["outcome"], "unknown");
                assert!(detail["published"].is_null());
            }
            ExplainKind::Disclosure => {
                assert_eq!(detail["state"], "possible");
                assert_eq!(detail["intent"]["path"], "webhook");
            }
            ExplainKind::Bound => {
                assert_eq!(
                    detail["parameter"],
                    serde_json::to_value(Param::VQuorum).unwrap()
                );
                assert!(!detail["guarantees"].as_array().unwrap().is_empty());
            }
        }
    }
}
#[test]
fn request_reports_effect_stance_journal_gap_wake_and_burn_authorization() {
    let item = Item::Request(RequestReport {
        reconciliations: Vec::new(),
        possible_duplicates: 0,
        id: attempt().record.request_id,
        state: rtk_delivery::RequestState::Submitted,
        final_outcome: None,
    });
    let report = assemble(
        SnapshotId([1; 32]),
        now(),
        Visibility::Object,
        &item,
        &trace(),
    )
    .unwrap();
    let json = serde_json::to_string(&report).unwrap();
    for field in [
        "outcome-unknown: evidence-gap",
        "at-most-once",
        "E3",
        "requested",
        "granted",
        "tier",
        "authorization",
        "role_version",
        "declared_destinations",
    ] {
        assert!(json.contains(field), "missing {field}: {json}");
    }
}

#[test]
fn requests_show_budget_settlement_and_authority_for_each_delegation() {
    use rtk_delivery::*;
    let mut budget = BudgetLedger::new(
        BudgetId([1; 16]),
        BudgetMode::Strict,
        CredentialControl::Controlled,
        100,
        1,
    );
    let maximum = defensible_maximum(
        CostInput {
            max_input: Some(0),
            max_output: Some(10),
            provider_output_cap: true,
            tool_cost: Some(0),
        },
        Some(PriceTable {
            version: Generation(1),
            input_price: 1,
            output_price: 1,
        }),
        BudgetMode::Strict,
    )
    .unwrap()
    .unwrap();
    let attempt = attempt().record;
    budget
        .reserve(
            attempt.attempt_id,
            attempt.effect_id,
            maximum,
            Ok(()),
            now(),
        )
        .unwrap();
    let settled = budget.settle(attempt.attempt_id, 4).unwrap();
    let mut trace = trace();
    trace.reservations.push(settled.clone());
    for (parent, delegate, version, generation) in [(1, 2, 3, 5), (2, 3, 7, 9)] {
        let role = rtk_policy::RoleDocument::unsigned(
            "operator",
            version,
            Default::default(),
            Default::default(),
            Some(message().space),
            Generation(generation),
            Some(principal(parent)),
            "delegation",
        )
        .unwrap();
        trace.delegations.push(DelegationTrace::from_role(
            principal(parent),
            principal(delegate),
            &role,
        ));
    }
    let report = assemble(
        SnapshotId([1; 32]),
        now(),
        Visibility::Object,
        &Item::Request(RequestReport {
            reconciliations: Vec::new(),
            possible_duplicates: 0,
            id: attempt.request_id,
            state: RequestState::Submitted,
            final_outcome: None,
        }),
        &trace,
    )
    .unwrap();
    assert_eq!(report.trace().reservations, vec![settled]);
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["trace"]["reservations"][0]["maximum"]["amount"], 10);
    assert_eq!(json["trace"]["reservations"][0]["settled"], 4);
    assert_eq!(json["trace"]["reservations"][0]["state"], "Settled");
    for (i, version, generation) in [(0, 3, 5), (1, 7, 9)] {
        assert_eq!(json["trace"]["delegations"][i]["role_version"], version);
        assert_eq!(
            json["trace"]["delegations"][i]["authority_generation"],
            generation
        );
    }
    assert_eq!(
        report.trace().delegations[0].delegate,
        report.trace().delegations[1].parent
    );
}
#[test]
fn revocation_scope_and_controller_objection_window_are_retained() {
    let revocation = revocation();
    let report = assemble(
        SnapshotId([1; 32]),
        now(),
        Visibility::Object,
        &Item::Revocation(revocation),
        &trace(),
    )
    .unwrap();
    let Item::Revocation(r) = report.detail().unwrap() else {
        panic!()
    };
    assert_eq!(r.kt_position, Some(Seq(12)));
    assert_eq!(r.propagation[0].remove_position, Some(Seq(14)));
    assert_eq!(r.stopped.len(), 1);
    assert_eq!(r.stops_at[0].at, Timestamp::from_millis(9000));
    assert_eq!(r.already_escaped.len(), 3);
    assert_eq!(r.suspect_actions.len(), 1);
    assert_eq!(r.rotate_at_source.len(), 1);
    let c = controller();
    assert_eq!(c.class, ControllerSeparation::Cc2);
    assert_eq!(c.pending[0].window_ends, Timestamp::from_millis(9000));
    assert_eq!(c.vetoes.len(), 1);
}

#[test]
fn uncommitted_revocations_cannot_claim_completed_cutoffs() {
    let mut record = revocation().record().clone();
    record.journal_position = None;
    assert_eq!(
        RevocationReport::new(record).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn key_reports_derive_status_freshness_from_verified_identity_bindings() {
    let mut rng = rtk_crypto::SeededRng::from_u64(706);
    let controller = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Controller);
    let external = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Controller);
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    // Two keys of the set put the binding in force at once (F1).
    let cosigner = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(707),
        rtk_crypto::KeyClass::Controller,
    );
    let set = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(controller.verifying_key()),
            KeyMaterial::Ed25519(cosigner.verifying_key()),
        ],
        1,
        1,
    )
    .unwrap();
    let expiry = now().saturating_add(DurationMs::from_days(30));
    let attestation = rtk_identity::IdentityAttestation::sign_ed25519(
        principal(1),
        key.clone(),
        now(),
        expiry,
        &controller,
        &external,
        None,
    )
    .unwrap();
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal(1),
            signed_at: now(),
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key,
                validity_start: now(),
                expiry,
                status_sources: vec![],
            }),
        },
        &[&controller, &cosigner],
    )
    .unwrap();
    let mut binding = rtk_identity::ExternalRoleBinding::new_verified_ed25519(
        principal(1),
        BindingRole::Controller,
        attestation,
        &set,
        &[],
        &authorization,
        &external.verifying_key(),
        now(),
        None,
        now(),
        DurationMs::from_hours(1),
        None,
        None,
    )
    .unwrap();
    let device_key = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device);
    let root_key = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::OrgRoot);
    let issuer =
        rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::IdentityAuthority);
    let org = OrgId::from_bytes([1; 16]);
    let root = rtk_identity::OrgRoot::new(org, root_key.verifying_key());
    let authority = rtk_identity::IdentityAuthorityKeyCertificate::sign(
        org,
        issuer.verifying_key(),
        now(),
        expiry,
        &root_key,
    )
    .unwrap();
    let device = DeviceId::from_bytes([1; 16]);
    let devices = rtk_identity::DeviceSet::from_initial(
        Signed::sign(
            DeviceCertificate {
                device,
                principal: principal(1),
                device_key: device_key.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(device),
                issued_at: now(),
            },
            &device_key,
        )
        .unwrap(),
        &device_key.verifying_key(),
        None,
    )
    .unwrap();
    let owner = rtk_identity::Principal::from_verified(
        &Signed::sign(
            PrincipalCredential {
                agent_of: None,
                may_add_agents: false,
                recovery_receipts: Vec::new(),
                external_roles: Vec::new(),
                enrollment_passkey: None,
                reissued: false,
                home_nonce: None,
                principal_id: principal(1),
                org,
                kind: PrincipalKind::Human,
                handle: None,
                controller_set: Some(set.clone()),
                objection_windows: Default::default(),
                issued_at: now(),
                expiry,
            },
            &issuer,
        )
        .unwrap(),
        &authority,
        &root,
        now(),
        devices,
    )
    .unwrap();
    let status = Signed::sign(
        rtk_identity::BindingStatusUpdate {
            principal: principal(1),
            binding: binding.binding_id().unwrap(),
            sources: binding.status_sources().to_vec(),
            polled_at: now(),
        },
        &issuer,
    )
    .unwrap();
    binding
        .update_status(&status, &owner, &authority, &root, now(), now())
        .unwrap();
    for (age, fresh) in [
        (DurationMs::ZERO, true),
        (DurationMs::from_hours(1), true),
        (DurationMs::from_hours(2), false),
    ] {
        let at = now().saturating_add(age);
        let report = KeyReport::from_binding(
            &binding,
            at,
            DurationMs::from_hours(1),
            at,
            DurationMs::from_hours(1),
        )
        .unwrap();
        let report = assemble(
            SnapshotId([1; 32]),
            at,
            Visibility::Object,
            &Item::Key(report),
            &Trace::default(),
        )
        .unwrap();
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["detail"]["key"]["external_status_fresh"], fresh);
        assert_eq!(
            json["detail"]["key"]["external_status_at"],
            serde_json::to_value(now()).unwrap()
        );
    }
    // Unusable freshness evidence still leaves the diagnostic key panel available.
    for (at, kt_head_at) in [
        (now().saturating_add(DurationMs::from_hours(2)), now()),
        (now(), now().saturating_add(DurationMs::from_hours(1))),
        (Timestamp::UNIX_EPOCH, Timestamp::UNIX_EPOCH),
    ] {
        let report = KeyReport::from_binding(
            &binding,
            at,
            DurationMs::from_hours(1),
            kt_head_at,
            DurationMs::from_hours(1),
        )
        .unwrap();
        let report = assemble(
            SnapshotId([1; 32]),
            at,
            Visibility::Object,
            &Item::Key(report),
            &Trace::default(),
        )
        .unwrap();
        let json = serde_json::to_value(&report).unwrap();
        let key = &json["detail"]["key"];
        assert!(key["external_status_fresh"].is_null());
        assert_eq!(
            key["external_status_at"],
            serde_json::to_value(now()).unwrap()
        );
        assert_eq!(key["binding_expiry"], serde_json::to_value(expiry).unwrap());
        assert_eq!(
            key["roles"],
            serde_json::to_value([BindingRole::Controller]).unwrap()
        );
        assert!(
            rtk_explain::diagram::mermaid(&report)
                .unwrap()
                .contains("external_status_fresh#58; null")
        );
    }
    assert_eq!(
        KeyReport::from_binding(
            &binding,
            now(),
            DurationMs::from_days(8),
            now(),
            DurationMs::from_hours(1)
        )
        .unwrap_err()
        .outcome(),
        Outcome::BoundViolated {
            parameter: Param::ExternalKeyStatusPolling
        }
    );
    let revocation = binding.revocation_statement(None).unwrap();
    binding
        .revoke_by_controllers(
            &revocation,
            &[(
                KeyMaterial::Ed25519(controller.verifying_key())
                    .id()
                    .unwrap(),
                ControllerSignature::Ed25519(
                    controller
                        .sign(rtk_identity::BINDING_REVOCATION, &revocation)
                        .unwrap(),
                ),
            )],
            &set,
            &[],
            now(),
            now(),
            now(),
            DurationMs::from_hours(1),
            None,
        )
        .unwrap();
    let revoked = KeyReport::from_binding(
        &binding,
        now(),
        DurationMs::from_hours(1),
        now(),
        DurationMs::from_hours(1),
    )
    .unwrap();
    let json = serde_json::to_value(revoked).unwrap();
    assert!(json["external_status_fresh"].is_null());
    assert_eq!(json["revoked_at"], serde_json::to_value(now()).unwrap());
}
#[test]
fn registrations_show_state_recipients_ledger_and_last_attempt() {
    let registrations: Vec<_> = all_items()
        .into_iter()
        .filter(|item| {
            matches!(
                item,
                Item::Link(_) | Item::Webhook(_) | Item::Bridge(_) | Item::Notify(_)
            )
        })
        .collect();
    assert_eq!(registrations.len(), 4);
    for item in registrations {
        let report = assemble(
            SnapshotId([1; 32]),
            now(),
            Visibility::Object,
            &item,
            &trace(),
        )
        .unwrap();
        let json = serde_json::to_value(&report).unwrap();
        let kind = serde_json::to_value(item.target().kind()).unwrap();
        let registration = &json["detail"][kind.as_str().unwrap()]["registration"];
        assert_eq!(registration["state"], "live");
        assert_eq!(registration["readers"], serde_json::json!(["named-sink"]));
        assert_eq!(registration["ledger"][0]["state"], "possible");
        assert_eq!(
            registration["last_attempt"]["recovery"],
            "outcome-unknown: evidence-gap"
        );
        assert_eq!(registration["redemptions"]["public"], 3);
    }
}
#[test]
fn visibility_and_opaque_failures_are_uniform() {
    assert_eq!(
        unavailable(ExplainKind::JoinRequest).outcome(),
        Outcome::NotAdmitted
    );
    assert_eq!(
        unavailable(ExplainKind::Locator).outcome(),
        Outcome::NotVisible
    );
    for item in all_items() {
        let kind = item.target().kind();
        let expected = match kind {
            ExplainKind::Locator => Outcome::NotVisible,
            ExplainKind::JoinRequest => Outcome::NotAdmitted,
            _ => Outcome::NotFound,
        };
        assert_eq!(
            assemble(
                SnapshotId([1; 32]),
                now(),
                Visibility::Hidden,
                &item,
                &trace()
            )
            .unwrap_err()
            .outcome(),
            expected
        );
        let public = assemble(
            SnapshotId([1; 32]),
            now(),
            Visibility::Metadata,
            &item,
            &trace(),
        );
        if matches!(
            kind,
            ExplainKind::Message | ExplainKind::Request | ExplainKind::Wake
        ) {
            let public = public.unwrap();
            assert!(public.detail().is_none());
            assert!(public.trace().labels.is_none());
            assert!(public.trace().attempts.is_empty());
            assert!(public.trace().denials.is_empty());
        } else {
            assert_eq!(public.unwrap_err().outcome(), expected);
        }
    }
    let item = Item::Locator(LocatorReport {
        id: LocatorId::from_bytes([3; 32]),
        target: Some(message()),
        resolution: Some(Outcome::NotVisible),
    });
    assert_eq!(
        assemble(
            SnapshotId([1; 32]),
            now(),
            Visibility::Object,
            &item,
            &trace()
        )
        .unwrap_err()
        .outcome(),
        Outcome::NotVisible
    );
    let item = Item::Disclosure(disclosure());
    let inspection = assemble(
        SnapshotId([1; 32]),
        now(),
        Visibility::DisclosureInspector,
        &item,
        &trace(),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(inspection.trace()).unwrap(),
        serde_json::to_value(Trace::default()).unwrap()
    );
}
#[test]
fn secret_and_private_authority_bytes_never_enter_reports() {
    let encodings = [
        "canary value that must never be disclosed",
        "Y2FuYXJ5IHZhbHVlIHRoYXQgbXVzdCBuZXZlciBiZSBkaXNjbG9zZWQ=",
        "63616e6172792076616c75652074686174206d757374206e6576657220626520646973636c6f736564",
        "canary%20value%20that%20must%20never%20be%20disclosed",
    ];
    for canary in encodings {
        let event = AuthorityEvent::RoleDowngrade {
            space: message().space,
            role: canary.into(),
            version: 7,
            document: canary.as_bytes().to_vec(),
        };
        assert!(serde_json::to_string(&event).unwrap().contains(canary));
        let mut t = trace();
        t.authority.push(AuthorityTrace::from_event(
            &event,
            Seq(12),
            Generation(3),
            now(),
        ));
        let raw = UseResult::Done {
            output: canary.as_bytes().to_vec(),
            echo_detected: true,
            ledger_ordinal: 2,
        };
        let mut s = secret();
        s.uses[0].outcome = UseOutcome::from_result(&raw);
        s.echoes = EchoRecord::from_result(&raw, now(), None)
            .into_iter()
            .collect();
        let report = assemble(
            SnapshotId([1; 32]),
            now(),
            Visibility::Object,
            &Item::Secret(Box::new(s)),
            &t,
        )
        .unwrap();
        let json = serde_json::to_string(&report).unwrap();
        let diagram = rtk_explain::diagram::mermaid(&report).unwrap();
        let debug = format!("{report:?}");
        let rce = rtk_codec::to_vec(&report).unwrap();
        for encoding in encodings {
            assert!(!json.contains(encoding));
            assert!(!debug.contains(encoding));
            assert!(!diagram.contains(encoding));
            assert!(
                !rce.windows(encoding.len())
                    .any(|w| w == encoding.as_bytes())
            );
            let escaped: String = encoding
                .chars()
                .map(|ch| {
                    if ch.is_ascii_alphanumeric() || " _-.".contains(ch) {
                        ch.to_string()
                    } else {
                        format!("#{};", u32::from(ch))
                    }
                })
                .collect();
            assert!(!diagram.contains(&escaped));
        }
        assert_eq!(
            UseOutcome::from_result(&UseResult::Refused(Outcome::SecretBudgetExhausted)),
            UseOutcome::Reported(Outcome::SecretBudgetExhausted)
        );
        assert!(json.contains("reveal-equivalent if your agent tries."));
        for field in [
            "containment",
            "opacity",
            "use_policy_and_pinning",
            "budget_guarantee",
            "transferred_uses",
            "import-from-device",
            "echoes",
        ] {
            assert!(json.contains(field));
        }
    }
}
#[test]
fn bound_explanation_names_unavailable_guarantee_without_a_weaker_label() {
    assert!(
        Param::KtMaxStaleness
            .check(rtk_types::defaults::Value::Duration(
                DurationMs::from_hours(48)
            ))
            .is_err()
    );
    let b = BoundReport::evaluate(
        Some(Param::KtMaxStaleness),
        &rtk_labels::Bounds::violated([Param::KtMaxStaleness]),
        &BTreeMap::new(),
    );
    assert!(!b.guarantees.is_empty());
    let ids: std::collections::BTreeSet<_> = b
        .guarantees
        .iter()
        .map(|g| g.as_ref().unwrap().record.id.as_str())
        .collect();
    assert_eq!(ids, ["host-confidentiality", "admission"].into());
    for guarantee in b.guarantees {
        let guarantee = guarantee.unwrap();
        assert!(guarantee.label().is_none());
        assert_eq!(
            guarantee.unavailable.unwrap().outcome,
            Some(Outcome::BoundViolated {
                parameter: Param::KtMaxStaleness
            })
        );
    }
}

#[test]
fn join_denial_preserves_observed_progress_without_exposing_its_cause() {
    let item = Item::JoinRequest(JoinRequestReport {
        id: RequestId::from_bytes([1; 16]),
        requester: principal(1),
        status: JoinRequestStatus::NotAdmitted,
    });
    let trace = Trace {
        lifecycle: vec![
            LifecycleEvent {
                stage: Stage::Accepted,
                at: now(),
                outcome: Some(Outcome::DurablyQueued),
            },
            LifecycleEvent {
                stage: Stage::Sequenced,
                at: now(),
                outcome: None,
            },
        ],
        denials: vec![Denial::Outcome(Outcome::SignatureInvalid)],
        ..trace()
    };
    let report = assemble(
        SnapshotId([1; 32]),
        now(),
        Visibility::Object,
        &item,
        &trace,
    )
    .unwrap();
    assert_eq!(
        report.trace().lifecycle[0].outcome,
        Some(Outcome::DurablyQueued)
    );
    assert_eq!(report.trace().lifecycle[1].stage, Stage::Sequenced);
    assert!(report.trace().attempts.is_empty());
    assert!(report.trace().authority.is_empty());
    assert!(report.trace().labels.is_none());
    assert!(report.trace().wake.is_empty());
    assert!(report.trace().burns.is_empty());
    assert!(report.trace().role_version.is_none());
    assert!(report.trace().authority_generation.is_none());
    assert_eq!(
        report.trace().denials,
        vec![Denial::Outcome(Outcome::NotAdmitted)]
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("signature-invalid")
    );
}

#[test]
fn disclosure_inspection_never_grants_other_object_or_consent_access() {
    for item in all_items()
        .into_iter()
        .filter(|i| !matches!(i, Item::Disclosure(_)))
    {
        assert_eq!(
            assemble(
                SnapshotId([1; 32]),
                now(),
                Visibility::DisclosureInspector,
                &item,
                &trace()
            )
            .unwrap_err(),
            unavailable(item.target().kind())
        );
    }
    let item = Item::Consent(ConsentView::evaluate(
        principal(2),
        Some(&publication(ConsentDecision::Allow, false)),
        now(),
        ConsentAction::Contact,
        &Default::default(),
        PrincipalKind::Human,
    ));
    assert_eq!(
        assemble(
            SnapshotId([1; 32]),
            now(),
            Visibility::Metadata,
            &item,
            &trace()
        )
        .unwrap_err()
        .outcome(),
        Outcome::NotFound
    );
}

#[test]
fn recipient_denials_hide_the_cause_unless_the_rule_allows_reveal() {
    let item = Item::Message(MessageReport {
        disclosures: rtk_labels::ux::DisclosureAnswer::new(&[], vec![]),
        message: message(),
        kind: Kind::Text,
        burn: HeaderBurnClass {
            triggers: BurnClass::new([]),
            hide_until_floor: false,
        },
    });
    let render = |denial| {
        assemble(
            SnapshotId([1; 32]),
            now(),
            Visibility::Object,
            &item,
            &Trace {
                denials: vec![denial],
                ..Default::default()
            },
        )
        .unwrap()
    };
    let encodings = |report: &ExplainReport| {
        (
            serde_json::to_vec(report).unwrap(),
            format!("{report:?}"),
            rtk_explain::diagram::mermaid(report).unwrap(),
            rtk_codec::to_vec(report).unwrap(),
        )
    };
    for action in [
        ConsentAction::Contact,
        ConsentAction::Wake,
        ConsentAction::Mention,
        ConsentAction::ReplyNotification,
        ConsentAction::Dispatch,
        ConsentAction::Secrets,
    ] {
        for (decision, reveal) in [
            (ConsentDecision::Deny, false),
            (ConsentDecision::Ask, false),
            (ConsentDecision::Deny, true),
        ] {
            let view = ConsentView::evaluate(
                principal(2),
                Some(&publication(decision, reveal)),
                now(),
                action,
                &Default::default(),
                PrincipalKind::Human,
            );
            let consent = render(Denial::from_consent(&view).unwrap());
            let json = serde_json::to_value(&consent).unwrap();
            assert!(!json.to_string().contains("published"));
            assert!(!json.to_string().contains("\"decision\""));
            if reveal {
                assert_eq!(
                    json["trace"]["denials"][0]["Recipient"]["revealed_rule"],
                    serde_json::to_value(view.revealed_rule()).unwrap()
                );
            } else {
                // Role and rate-limit denials carry only this same recipient-policy outcome.
                let outcome = view.outcome().unwrap().clone();
                let other = render(Denial::Outcome(outcome.clone()));
                let gathered = render(Denial::Recipient {
                    outcome,
                    revealed_rule: None,
                });
                assert_eq!(encodings(&consent), encodings(&other));
                assert_eq!(encodings(&gathered), encodings(&other));
            }
        }
    }
}
