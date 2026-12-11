//! Standing cases over the shipped outbound machine and boundary authorizers.
use super::*;
use rtk_delivery::*;
use rtk_proto::*;

pub(super) fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    now: Timestamp,
    signer: &SigningKey,
) -> std::result::Result<(), Error> {
    let allowed = EgressAuthorization {
        registration: Ok(()),
        approval: Ok(()),
        per_principal_burn: false,
        author_consent: Ok(()),
        authority: Ok(()),
        budget: Ok(()),
        burn: Ok(()),
        network: Ok(()),
    };
    let mut burned = allowed.clone();
    burned.burn = Err(Outcome::BurnedBeforeDelivery);
    let mut stale = allowed.clone();
    stale.author_consent = Err(Outcome::PolicyInputStale);
    results.entry("H-EFF-5").or_default().extend([
        check(
            "burn refuses outbound retry",
            authorize_egress(&burned)
                == AuthorizationDecision::Rejected(Outcome::BurnedBeforeDelivery),
        ),
        check(
            "stale consent defers outbound delivery",
            authorize_egress(&stale) == AuthorizationDecision::Deferred(Outcome::PolicyInputStale),
        ),
    ]);
    let bridge = BridgeAuthorization {
        attachment: Ok(()),
        approval: Ok(()),
        operator_declared: true,
        direct_space: false,
        secret: false,
        per_principal_burn: false,
        consent: Ok(()),
        burn: Ok(()),
        authority: Ok(()),
        network: Ok(()),
        relay_header_protection: true,
    };
    projections(results, now, &allowed, &bridge)?;
    let mut unprotected = bridge.clone();
    unprotected.relay_header_protection = false;
    let mut direct = bridge.clone();
    direct.direct_space = true;
    let mut secret = bridge.clone();
    secret.secret = true;
    results.insert(
        "H-LNK-8",
        vec![
            check(
                "mirror bridge cannot attach to direct space",
                bridge_route(&direct, false) == BridgeRoute::NotBridged(Outcome::PolicyDenied),
            ),
            check(
                "protected relay route allowed",
                bridge_route(&bridge, true) == BridgeRoute::Content,
            ),
            check(
                "missing relay header protection refuses content",
                bridge_route(&unprotected, true)
                    == BridgeRoute::Placeholder(Outcome::CapabilityAbsent),
            ),
            check(
                "secret never mirrored as content",
                bridge_route(&secret, false) == BridgeRoute::Placeholder(Outcome::PolicyDenied),
            ),
        ],
    );
    let notify = NotifyAuthorization {
        registration: Ok(()),
        space_policy: Ok(()),
        event_opted_in: true,
        burn: Ok(()),
    };
    let mut no_opt_in = notify.clone();
    no_opt_in.event_opted_in = false;
    let mut burned_notice = notify.clone();
    burned_notice.burn = Err(Outcome::BurnedBeforeDelivery);
    results.insert(
        "H-LNK-9",
        vec![
            check(
                "opted-in notice authorized",
                authorize_notify(&notify).is_ok(),
            ),
            check(
                "notice requires opt-in",
                refused(
                    authorize_notify(&no_opt_in),
                    Outcome::DeclinedByRecipientPolicy,
                ),
            ),
            check(
                "burn prevents notice",
                refused(
                    authorize_notify(&burned_notice),
                    Outcome::BurnedBeforeDelivery,
                ),
            ),
        ],
    );
    let binding = SignerBinding {
        device: d(1),
        key: signer.verifying_key(),
    };
    let checks = EffectChecks {
        authority: Ok(()),
        budget: Ok(()),
        burn: Ok(()),
        consent: Ok(()),
        current_holder: d(1),
        claim_generation: Generation(1),
        lease_expires: now.saturating_add(DurationMs::from_hours(1)),
        deadline: now.saturating_add(DurationMs::from_hours(1)),
        evidence_complete: true,
        broker_regressed: false,
    };
    let mut outcomes = Vec::new();
    for (n, (class, kind)) in [
        (EffectClass::E3, OutboundKind::EgressWebhook),
        (EffectClass::E2, OutboundKind::EgressWebhook),
        (EffectClass::E3, OutboundKind::BridgeChat),
        (EffectClass::E3, OutboundKind::NotifyNotice),
    ]
    .into_iter()
    .enumerate()
    {
        let id = EffectId::from_bytes([n as u8 + 21; 32]);
        let attempt = AttemptId::from_bytes([n as u8 + 21; 16]);
        let ledger = LedgerId([n as u8 + 21; 16]);
        let effect_key = EffectKey::generate(rng);
        let record = Signed::sign(
            AttemptRecord {
                attempt_id: attempt,
                effect_id: id,
                request_id: request(),
                claim_generation: Generation(1),
                effect_class: class,
                executor: d(1),
                time: now,
                disclosure_ref: Some(ledger),
                args_commitment: ArgsCommitment(rtk_crypto::args_commitment(
                    &effect_key,
                    "outbound",
                    &false,
                    &space(),
                    &id,
                )?),
            },
            signer,
        )?;
        let disclosure = Signed::sign(
            DisclosureIntent {
                ledger_id: ledger,
                attempt_id: attempt,
                space: space(),
                object: DisclosedObject::Message(message()),
                path: DisclosurePath::Webhook,
                recipient_class: RecipientClass::NamedSink,
                host_operated: true,
                actor: d(1),
                time: now,
                expiry: None,
            },
            signer,
        )?;
        let event = AttemptEvent::new(record.clone(), Some(disclosure), BTreeSet::new())?;
        let contract =
            crate::trace::Contract::rehearsal(class, kind.default_stance()).classification()?;
        let mut machine = OutboundMachine::new(kind, id, request(), contract, now)?;
        machine.authorize(authorize_egress(&allowed), now)?;
        if kind == OutboundKind::NotifyNotice {
            let mut bare = record.statement.clone();
            bare.disclosure_ref = None;
            let bare = AttemptEvent::new(Signed::sign(bare, signer)?, None, BTreeSet::new())?;
            results.entry("H-LNK-9").or_default().push(check(
                "notify refuses missing ledger intent",
                refused(
                    machine.prepare(
                        bare,
                        &binding,
                        &effect_key,
                        "outbound",
                        &false,
                        &space(),
                        &checks,
                        now,
                    ),
                    Outcome::PolicyDenied,
                ),
            ));
        }

        let pending = machine.prepare(
            event,
            &binding,
            &effect_key,
            "outbound",
            &false,
            &space(),
            &checks,
            now,
        )?;
        let offline = refused(
            machine.journal_result(pending.dedup_key()?, JournalResult::Unavailable),
            Outcome::JournalUnavailable,
        ) && machine.start(&effect_key, &checks, now).is_err();
        results.entry("H-OFF-2").or_default().push(check(
            "E2/E3 outbound cannot start without journal acknowledgement",
            offline,
        ));
        machine.journal_result(pending.dedup_key()?, JournalResult::DurableApplied)?;
        let mut burn_checks = checks.clone();
        burn_checks.burn = Err(Outcome::BurnedBeforeDelivery);
        results.entry("H-RACE-2").or_default().push(check(
            "burn checked before first outbound byte",
            refused(
                machine.clone().start(&effect_key, &burn_checks, now),
                Outcome::BurnedBeforeDelivery,
            ),
        ));
        let mut pre_call = machine.clone();
        pre_call.start(&effect_key, &checks, now)?;
        let pre_outcome = pre_call.response(None, Some(Seq(6)), now)?;
        outcomes.push(check(
            "pre-byte failure is definite",
            pre_outcome.status == OutcomeStatus::FailedDefinite
                && pre_outcome.details_seq.is_some(),
        ));
        machine.start(&effect_key, &checks, now)?;
        machine.first_byte_written(now)?;
        let outcome = machine.response(None, Some(Seq(7)), now)?;
        outcomes.push(check(
            "lost response after first byte is ambiguous",
            outcome.status == OutcomeStatus::Unknown,
        ));
        let pending =
            machine.record_outcome(Signed::sign(outcome, signer)?, &binding, &checks, now)?;
        machine.journal_result(pending.dedup_key()?, JournalResult::DurableApplied)?;
        if class == EffectClass::E3 && kind.default_stance() == E3Stance::AtMostOnce {
            outcomes.push(check(
                "default outbound does not retry lost response",
                machine.state() == OutboundState::OutcomeUnknown
                    && machine.start(&effect_key, &checks, now).is_err(),
            ));
        }
        let mut recovered = OutboundMachine::new(kind, id, request(), contract, now)?;
        let action = recovered.recover(
            record,
            None,
            &binding,
            "outbound",
            &false,
            &space(),
            true,
            &effect_key,
        )?;
        outcomes.push(check(
            "outbound recovery honors effect contract",
            match (class, kind.default_stance()) {
                (EffectClass::E2, _) => {
                    action
                        == RecoveryAction::Lookup(ExtKey(rtk_crypto::ext_key(&effect_key, &id, 0)))
                }
                (_, E3Stance::AtLeastOnce) => {
                    action == RecoveryAction::RetrySameKey
                        && recovered.effect().duplicate_count() == 1
                }
                _ => action == RecoveryAction::Reconcile,
            },
        ));
        if kind == OutboundKind::BridgeChat {
            results.insert("H-EFF-6", vec![check("mirror send crosses first-byte boundary and burn prevents another content post", machine.effect().disclosure_state() == Some(DisclosureState::Possible) && authorize_egress(&burned) == AuthorizationDecision::Rejected(Outcome::BurnedBeforeDelivery))]);
        }
    }
    results.insert("H-EFF-7", outcomes);
    Ok(())
}

fn projections(
    results: &mut Results,
    now: Timestamp,
    egress: &EgressAuthorization,
    bridge: &BridgeAuthorization,
) -> std::result::Result<(), Error> {
    use rtk_policy::{
        ConsentProjection, DerivativeExportDecision as Decision, DerivativeKind as Kind,
        PolicyError, ProjectionStore, evaluate_derivative_export_kind,
    };
    let mut projections = ProjectionStore::default();
    let registration = rtk_types::RegistrationId::from_bytes([0; 16]);
    let platform = Kind::Bridge {
        platform: "chat".into(),
    };
    let policy = DerivativePolicy {
        cross_post: DerivativeValue::Allow,
        webhook: DerivativeValue::Allow,
        bridge_platforms: ["chat".to_owned()].into(),
        ..Default::default()
    };
    let window = DurationMs::from_hours(1);
    let expired = now
        .saturating_add(window)
        .saturating_add(DurationMs::from_millis(1));
    let decide = |store: &ProjectionStore, author, time, kind, attachment| {
        evaluate_derivative_export_kind(
            time,
            author,
            space(),
            &policy,
            store,
            kind,
            attachment,
            window,
        )
    };
    let checks = results.entry("H-RPL-15").or_default();
    for (n, name) in [
        (1, "author before attachment"),
        (2, "author joining later"),
        (3, "silent headless agent"),
    ] {
        let mut projection = ConsentProjection {
            principal: p(n),
            space: space(),
            cg: 1,
            value: DerivativeValue::Allow,
            bridge_attachments: BTreeSet::new(),
            published_at: now,
        };
        if n != 3 {
            projections.accept(projection.clone())?;
        }
        let result = decide(
            &projections,
            p(n),
            now,
            platform.clone(),
            Some(registration),
        );
        checks.push(check(
            &format!("{name} withheld until opt-in"),
            if n == 3 {
                result == Err(PolicyError::PolicyStaleSyncRequired)
            } else {
                result == Ok(Decision::Withheld)
            },
        ));
        projection.cg += 1;
        projection.bridge_attachments.insert(registration);
        projections.accept(projection)?;
        checks.push(check(
            &format!("{name} opt-in only covers the named platform and attachment"),
            decide(
                &projections,
                p(n),
                now,
                platform.clone(),
                Some(registration),
            )? == Decision::Allowed
                && decide(&projections, p(n), now, platform.clone(), None)? == Decision::Withheld
                && decide(
                    &projections,
                    p(n),
                    now,
                    Kind::Bridge {
                        platform: "other".into(),
                    },
                    Some(registration),
                )? == Decision::Withheld,
        ));
    }
    let checks = results.entry("H-RPL-14").or_default();
    for (name, author, time) in [("stale", p(1), expired), ("unknown", p(4), now)] {
        let gate = |kind| {
            decide(&projections, author, time, kind, Some(registration))
                .map(|_| ())
                .map_err(|error| error.outcome())
        };
        let unavailable = Outcome::PolicyStaleSyncRequired;
        checks.push(check(
            &format!("{name} projection blocks export"),
            gate(Kind::CrossPost) == Err(unavailable.clone()),
        ));
        let mut mirror = bridge.clone();
        mirror.consent = gate(platform.clone());
        checks.push(check(
            &format!("{name} projection blocks mirrored content"),
            bridge_route(&mirror, false) == BridgeRoute::Placeholder(unavailable.clone()),
        ));
        let mut delivery = egress.clone();
        delivery.author_consent = gate(Kind::Webhook);
        checks.push(check(
            &format!("{name} projection defers webhook"),
            authorize_egress(&delivery) == AuthorizationDecision::Deferred(unavailable),
        ));
    }
    Ok(())
}
