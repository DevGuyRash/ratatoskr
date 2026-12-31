//! Standing cases over the shipped outbound machine and boundary authorizers.
use super::*;
use rtk_delivery::*;
use rtk_labels::{
    labels::{ExposureRecord, LabelHistory, Position},
    ledger::{DisclosureLedger, JournalAppend},
};
use rtk_proto::*;
use rtk_retention::{
    copy::RecipientCopy,
    derivatives::{ExternalBurnDecision, SourceClass, external_delivery},
    feed::{BurnFeed, GatedAction},
};

pub(super) fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    signer: &SigningKey,
    source: &SourceClass,
    before: &BurnFeed,
    after: &BurnFeed,
    burned_at: Timestamp,
) -> std::result::Result<(), Error> {
    let now = source.sequenced_at;
    let copy = RecipientCopy::new(source.source, p(2), now);
    let freshness = rtk_types::defaults::BURN_SYNC_MAX_STALENESS;
    let stale_at = now
        .saturating_add(freshness)
        .saturating_add(DurationMs::from_millis(1));
    let mut labels = label_input(now);
    labels.host_readable_exports_enabled = true;
    let mut history = LabelHistory::new();
    history.advance(
        Position {
            epoch: rtk_labels::Epoch(1),
            seq: Seq(1),
        },
        Generation(1),
        &labels,
        now,
    )?;
    let mut live = DisclosureLedger::new(space());
    let mut restored = DisclosureLedger::new(space());
    let ack = |position| JournalAppend::Durable {
        position,
        independent: true,
    };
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
    let mut stale = allowed.clone();
    stale.author_consent = Err(Outcome::PolicyInputStale);
    results.entry("H-EFF-5").or_default().push(check(
        "stale consent defers outbound delivery",
        authorize_egress(&stale) == AuthorizationDecision::Deferred(Outcome::PolicyInputStale),
    ));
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
    let account = rtk_bridges::identity::Account {
        platform: rtk_bridges::Platform::Slack,
        workspace: "team".into(),
        user: "visitor".into(),
    };
    let mut certificate = DeviceCertificate {
        principal: p(1),
        device: d(1),
        device_key: signer.verifying_key(),
        client_class: rtk_types::ClientClass::Native,
        key_custody: rtk_types::KeyCustody::PrincipalHeld,
        admitted_by: Admitter::Device(d(1)),
        issued_at: now,
    };
    let denied = refused(
        account.pair_kind(&certificate, None, p(2)),
        Outcome::PolicyDenied,
    );
    certificate.key_custody =
        rtk_types::KeyCustody::OperatedBy("bridge-operator".parse().map_err(|_| Error::Malformed)?);
    let kind = account.pair_kind(&certificate, None, p(2))?;
    let (mut group, principals) = kind
        .initial_group(p(1), true)
        .map_err(|e| Error::Refused(e.outcome()))?;
    let valid = kind.verify_membership(p(1), &group).is_ok()
        && group.membership.check(&certificate).is_ok();
    group.membership = Default::default();
    let label = kind
        .bridged_label(p(1))
        .map_err(|e| Error::Refused(e.outcome()))?;
    results.insert(
        "H-LNK-8",
        vec![
            check(
                "bridge creation requires operated custody",
                denied && valid && principals == [p(1), p(2)],
            ),
            check(
                "substituted invitation lock is refused",
                refused(
                    kind.verify_membership(p(1), &group),
                    Outcome::HeaderMismatch,
                ),
            ),
            check(
                "platform-only account offers only a bridged pair",
                matches!(
                    rtk_bridges::identity::start_offer(None, false),
                    rtk_bridges::identity::StartOffer::BridgedOnly
                ) && refused(kind.bridged_label(p(2)), Outcome::PolicyDenied),
            ),
            check(
                "pair label discloses both readers and never claims direct",
                label.is_some_and(|(label, text)| {
                    label == ConfidentialityLabel::Sealed
                        && text.contains("team/visitor")
                        && text.contains("bridge operator and Slack read everything here")
                        && !text.contains("direct")
                }),
            ),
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
        device: d(2),
        key: signer.verifying_key(),
    };
    let checks = EffectChecks {
        authority: Ok(()),
        budget: Ok(()),
        burn: Ok(()),
        consent: Ok(()),
        current_holder: d(2),
        claim_generation: Generation(1),
        lease_expires: now.saturating_add(DurationMs::from_hours(1)),
        deadline: now.saturating_add(DurationMs::from_hours(1)),
        evidence_complete: true,
        broker_regressed: false,
    };
    let mut outcomes = Vec::new();
    for (n, (class, kind, stance)) in [
        (
            EffectClass::E3,
            OutboundKind::EgressWebhook,
            E3Stance::AtMostOnce,
        ),
        (
            EffectClass::E2,
            OutboundKind::EgressWebhook,
            E3Stance::AtMostOnce,
        ),
        (
            EffectClass::E3,
            OutboundKind::BridgeChat,
            E3Stance::AtLeastOnce,
        ),
        (
            EffectClass::E3,
            OutboundKind::NotifyNotice,
            E3Stance::AtLeastOnce,
        ),
        (
            EffectClass::E3,
            OutboundKind::EgressWebhook,
            E3Stance::AtLeastOnce,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (action, path, recipient_class) = match kind {
            OutboundKind::EgressWebhook => (
                GatedAction::Egress,
                DisclosurePath::Webhook,
                RecipientClass::NamedSink,
            ),
            OutboundKind::BridgeChat => (
                GatedAction::BridgePost,
                DisclosurePath::Bridge("mirror".into()),
                RecipientClass::NamedPlatform,
            ),
            OutboundKind::NotifyNotice => (
                GatedAction::Notify,
                DisclosurePath::Notify("new-message".into()),
                RecipientClass::NamedPlatform,
            ),
            _ => return Err(Error::Malformed),
        };
        let transmission = |feed, first_byte, time| {
            external_delivery(feed, action, source, &copy, first_byte, time, freshness)
        };
        let gate = |feed, time| -> std::result::Result<(), Outcome> {
            match transmission(feed, None, time).map_err(|error| error.outcome())? {
                ExternalBurnDecision::Eligible => Ok(()),
                ExternalBurnDecision::Deferred => Err(Outcome::PolicyInputStale),
                _ => Err(Outcome::BurnedBeforeDelivery),
            }
        };
        let authorize = |burn| match kind {
            OutboundKind::BridgeChat => match bridge_route(
                &BridgeAuthorization {
                    burn,
                    ..bridge.clone()
                },
                false,
            ) {
                BridgeRoute::Content => AuthorizationDecision::Authorized,
                BridgeRoute::NotBridged(reason) | BridgeRoute::Placeholder(reason) => {
                    AuthorizationDecision::Rejected(reason)
                }
            },
            OutboundKind::NotifyNotice => match authorize_notify(&NotifyAuthorization {
                burn,
                ..notify.clone()
            }) {
                Ok(()) => AuthorizationDecision::Authorized,
                Err(error) => AuthorizationDecision::Rejected(error.outcome()),
            },
            _ => authorize_egress(&EgressAuthorization {
                burn,
                ..allowed.clone()
            }),
        };
        let retry = authorize(gate(after, burned_at));
        let stopped = retry == AuthorizationDecision::Rejected(Outcome::BurnedBeforeDelivery);
        results.entry("H-RACE-2").or_default().push(check(
            &format!("{kind:?} requires a fresh feed at authorization"),
            transmission(before, None, stale_at)? == ExternalBurnDecision::Deferred
                && authorize(gate(before, stale_at)) != AuthorizationDecision::Authorized,
        ));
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
                executor: d(2),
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
                webhook: None,
                ledger_id: ledger,
                attempt_id: attempt,
                space: space(),
                object: DisclosedObject::Message(source.source),
                path: path.clone(),
                recipient_class,
                host_operated: true,
                actor: d(2),
                time: now,
                expiry: None,
            },
            signer,
        )?;
        let event = AttemptEvent::new(record.clone(), Some(disclosure.clone()), BTreeSet::new())?;
        let contract = crate::trace::Contract::rehearsal(class, stance).classification()?;
        let mut machine = OutboundMachine::new(kind, id, request(), contract, now)?;
        let mut stale = machine.clone();
        let decision = stale.authorize(authorize(gate(before, stale_at)), stale_at)?;
        results.entry("H-ADV-5").or_default().push(check(
            &format!("{kind:?} cannot start while the feed is withheld"),
            matches!(decision, OutboundState::Rejected | OutboundState::Deferred)
                && refused(
                    stale.start(&effect_key, &checks, stale_at),
                    Outcome::PolicyDenied,
                ),
        ));
        machine.authorize(authorize(gate(before, now)), now)?;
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
        let EvidenceEvent::Attempt(attempt) = &pending else {
            return Err(Error::Malformed);
        };
        let authorized = live.authorize_intent(
            *attempt.clone(),
            &binding.key,
            &history,
            Generation(1),
            now,
            None,
        )?;
        let position = Seq(2 * n as u64 + 1);
        let no_ack = refused(
            live.apply(authorized.clone(), JournalAppend::Unavailable),
            Outcome::JournalUnavailable,
        ) && live.entry(ledger).is_none();
        live.apply(authorized, ack(position))?;
        machine.journal_result(pending.dedup_key()?, JournalResult::DurableApplied)?;
        let mut replay_history = history.clone();
        restored.replay(pending, position, &mut replay_history)?;
        results.entry("H-ADM-5").or_default().push(check(
            "durable disclosure creates exposure mark on replay",
            replay_history.exposures().iter().any(|entry| matches!(entry, ExposureRecord::Mark(mark) if mark.ledger == ledger && mark.possible)),
        ));
        results.entry("H-EFF-8").or_default().push(check(
            &format!("{kind:?} shares a durable append and recovers a possible exposure"),
            offline
                && no_ack
                && restored
                    .entry(ledger)
                    .is_some_and(|entry| entry.state() == DisclosureState::Possible),
        ));
        let mut burn_checks = checks.clone();
        burn_checks.burn = gate(after, burned_at);
        results.entry("H-RACE-2").or_default().push(check(
            &format!("{kind:?} burn before first byte stops the call"),
            stopped
                && transmission(after, None, burned_at)?
                    == ExternalBurnDecision::CancelBeforeFirstByte
                && refused(
                    machine.clone().start(&effect_key, &burn_checks, burned_at),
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
        let mut sink = crate::canonical::External::default();
        let permit = machine.start(&effect_key, &checks, now)?;
        live.start(ledger, &mut history, Generation(1), now)?;
        machine.first_byte_written(now)?;
        sink.call(permit.ext_key, class == EffectClass::E2);
        let left = transmission(after, Some(now), burned_at)?
            == ExternalBurnDecision::AlreadyInFlightNotRecallable;
        results.entry("H-RACE-2").or_default().push(check(
            &format!("{kind:?} in flight stays visible in the disclosure ledger"),
            left && live.entry(ledger).is_some_and(|entry| {
                entry.state() == DisclosureState::Possible && entry.intent().path == path
            }),
        ));
        if kind == OutboundKind::EgressWebhook {
            let mut delivered = machine.clone();
            let signed = Signed::sign(delivered.response(Some(204), Some(Seq(7)), now)?, signer)?;
            let event = delivered.record_outcome(signed.clone(), &binding, &checks, now)?;
            delivered.journal_result(event.dedup_key()?, JournalResult::DurableApplied)?;
            live.record_outcome(signed, &binding.key, ack(Seq(position.0 + 1)), &mut history)?;
            results.entry("H-EFF-5").or_default().push(check(
                "burn stops webhook retries without recalling acknowledged copies",
                stopped
                    && left
                    && delivered.state() == OutboundState::Acknowledged
                    && live
                        .entry(ledger)
                        .is_some_and(|entry| entry.state() == DisclosureState::Acknowledged),
            ));
        }
        let outcome = machine.response(None, Some(Seq(7)), now)?;
        outcomes.push(check(
            "lost response after first byte is ambiguous",
            outcome.status == OutcomeStatus::Unknown,
        ));
        let pending =
            machine.record_outcome(Signed::sign(outcome, signer)?, &binding, &checks, now)?;
        machine.journal_result(pending.dedup_key()?, JournalResult::DurableApplied)?;
        if class == EffectClass::E3 && stance == E3Stance::AtMostOnce {
            outcomes.push(check(
                "default outbound does not retry lost response",
                machine.state() == OutboundState::OutcomeUnknown
                    && machine.start(&effect_key, &checks, now).is_err(),
            ));
        }
        let mut recovered = OutboundMachine::new(kind, id, request(), contract, now)?;
        let action = recovered.recover(
            record.clone(),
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
            match (class, stance) {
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
        if kind == OutboundKind::EgressWebhook {
            match (class, stance) {
                (EffectClass::E3, E3Stance::AtMostOnce) => {
                    let unknown = action == RecoveryAction::Reconcile
                        && recovered.state() == OutboundState::OutcomeUnknown
                        && refused(
                            recovered.start(&effect_key, &checks, now),
                            Outcome::PolicyDenied,
                        )
                        && sink.effects == [permit.ext_key];
                    results.entry("H-EFF-8").or_default().push(check(
                        "after the sink acts a crash without a signed outcome leaves the attempt unknown",
                        unknown && restored.entry(ledger).is_some_and(|entry| entry.state() == DisclosureState::Possible),
                    ));
                    outcomes.push(check(
                        "default webhook cannot repeat the observed effect",
                        unknown,
                    ));
                }
                (EffectClass::E2, _) => {
                    let RecoveryAction::Lookup(key) = action else {
                        return Err(Error::Malformed);
                    };
                    let found = sink.lookup(key, true);
                    let lookup = if found {
                        LookupResult::Found
                    } else {
                        LookupResult::NotFound
                    };
                    let outcome = recovered.record_lookup(lookup, Some(Seq(8)), &checks, now)?;
                    let append = recovered.record_outcome(
                        Signed::sign(outcome, signer)?,
                        &binding,
                        &checks,
                        now,
                    )?;
                    let state = recovered
                        .journal_result(append.dedup_key()?, JournalResult::DurableApplied)?;
                    outcomes.push(check(
                        "E2 lookup confirms the existing effect without resending",
                        found && state == OutboundState::Acknowledged && sink.effects == [key],
                    ));
                }
                (EffectClass::E3, E3Stance::AtLeastOnce) => {
                    let attempt_id = AttemptId::from_bytes([91; 16]);
                    let next = LedgerId([91; 16]);
                    let event = AttemptEvent::new(
                        Signed::sign(
                            AttemptRecord {
                                attempt_id,
                                disclosure_ref: Some(next),
                                ..record.statement
                            },
                            signer,
                        )?,
                        Some(Signed::sign(
                            DisclosureIntent {
                                ledger_id: next,
                                attempt_id,
                                ..disclosure.statement
                            },
                            signer,
                        )?),
                        BTreeSet::new(),
                    )?;
                    let mut burned = recovered.clone();
                    let decision =
                        burned.authorize(authorize(gate(after, burned_at)), burned_at)?;
                    let retry = burned.start(&effect_key, &burn_checks, burned_at);
                    if let Ok(permit) = &retry {
                        sink.call(permit.ext_key, false);
                    }
                    outcomes.push(check(
                        crate::coverage::WEBHOOK_RETRY,
                        decision == OutboundState::Rejected
                            && retry.is_err()
                            && restored
                                .entry(ledger)
                                .is_some_and(|entry| entry.state() == DisclosureState::Possible)
                            && sink.effects == [permit.ext_key],
                    ));
                    recovered.authorize(authorize(gate(before, now)), now)?;
                    let append = recovered.prepare(
                        event,
                        &binding,
                        &effect_key,
                        "outbound",
                        &false,
                        &space(),
                        &checks,
                        now,
                    )?;
                    recovered.journal_result(append.dedup_key()?, JournalResult::DurableApplied)?;
                    let retry = recovered.start(&effect_key, &checks, now)?;
                    recovered.first_byte_written(now)?;
                    let duplicate = sink.call(retry.ext_key, false);
                    outcomes.push(check(
                        "opted-in webhook retry repeats the same key and reports one duplicate",
                        duplicate
                            && sink.effects == [permit.ext_key, permit.ext_key]
                            && recovered.effect().duplicate_count() == 1,
                    ));
                }
                _ => return Err(Error::Malformed),
            }
        }
        if kind == OutboundKind::BridgeChat {
            results.insert("H-EFF-6", vec![check("mirror send crosses first-byte boundary and burn prevents another content post", machine.effect().disclosure_state() == Some(DisclosureState::Possible) && stopped)]);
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
        thread: None,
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
            bridge_threads: Default::default(),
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
                        thread: None,
                    },
                    Some(registration),
                )? == Decision::Withheld,
        ));
    }
    let checks = results.entry("H-RPL-14").or_default();
    let mut projections = ProjectionStore::default();
    projections.accept(ConsentProjection {
        principal: p(1),
        space: space(),
        cg: 1,
        value: DerivativeValue::Allow,
        bridge_attachments: [registration].into(),
        published_at: now,
        bridge_threads: Default::default(),
    })?;
    let limit = freshness_limit(rtk_types::Param::ConsentFreshness)?;
    let beyond = limit.saturating_add(DurationMs::from_millis(1));
    for (criterion, age, fresh) in [
        (crate::coverage::OPT_IN_FRESH, limit, true),
        (crate::coverage::OPT_IN_STALE, beyond, false),
    ] {
        let export = |attachment, freshness| {
            evaluate_derivative_export_kind(
                now.saturating_add(age),
                p(1),
                space(),
                &policy,
                &projections,
                platform.clone(),
                attachment,
                freshness,
            )
        };
        let granted = export(Some(registration), limit);
        let expected = if fresh {
            granted == Ok(Decision::Allowed) && export(None, limit) == Ok(Decision::Withheld)
        } else {
            refused(granted, Outcome::PolicyStaleSyncRequired)
        };
        checks.push(check(
            criterion,
            expected
                && refused(
                    export(Some(registration), beyond),
                    Outcome::BoundViolated {
                        parameter: rtk_types::Param::ConsentFreshness,
                    },
                ),
        ));
    }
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
