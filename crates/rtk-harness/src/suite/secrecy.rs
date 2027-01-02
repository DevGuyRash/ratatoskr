//! §§7.11 and 21.2. Exercise the release boundary with synthetic markers only.
use super::*;
use crate::secrets::Canary;
use rtk_custodian::adapter::{Finish, PlanInput, StepResult, harness};
use rtk_proto::{Payload, SealedBody, SecretPayload};
use rtk_secrets::{
    custody::RecipientPath,
    policy::{Destination, Parameter, ParameterRule, UseClause, UseForm, UsePolicy},
};
use rtk_types::{SecretHandle, SecretKind};

pub(super) fn projections(
    results: &mut Results,
    rng: &mut SeededRng,
    now: Timestamp,
    secret: SecretPayload,
    canary: Canary,
) -> Result<(), Error> {
    use rtk_adapters::briefing::{
        Body, Briefing, BriefingMessage, Item, Occasion, Own, SecretHandleInfo, Trust,
    };
    use rtk_api::dto::{
        SecretBudgetInput, SecretMetadataInput, SecretPolicyInput, SecretPutRequest,
        SecretUseRequest,
    };
    use rtk_explain::explain::{Item as Explanation, Target, Trace, Visibility, assemble};

    let body = SealedBody::new(
        Payload::Secret(secret.clone()),
        rtk_crypto::FrankingKey::generate(rng),
    );
    let view = rtk_sdk::SealedBodyView::of(&body, None, None);
    let projected_kind = view.payload.kind();
    let Payload::Secret(projected) = view.payload else {
        return Err(Error::Malformed);
    };
    let handle = projected.handle.clone();
    let id = handle.id();
    let text = id.to_string();
    let checks = results.entry("H-SEC-2").or_default();
    checks.push(check(
        "direct model body has only a handle, no envelopes or policy",
        !secret.envelopes.is_empty()
            && !secret.policy.is_empty()
            && projected.envelopes.is_empty()
            && projected.policy.is_empty()
            && handle == secret.handle,
    ));
    let deadline = handle.expiry();
    let tool = SecretUseRequest {
        space: space(),
        request: request(),
        handle: id,
        use_name: handle.uses()[0].name.clone(),
        args: serde_json::json!({}),
        deadline,
    };
    let args = serde_json::to_vec(&tool).map_err(|_| Error::Malformed)?;
    checks.push(check(
        "tool argument carries only the handle",
        canary.scan(&args).is_ok()
            && serde_json::from_slice::<SecretUseRequest>(&args).is_ok_and(|r| r.handle == id),
    ));
    let quoted = |text: String| Item::new(Own::new("fixture")).quote(text);
    let briefing = Briefing {
        agent: p(2),
        occasion: Occasion::Activated,
        unread_messages: vec![BriefingMessage {
            message: message(),
            sender: p(1),
            kind: rtk_types::Kind::Text,
            trust: Trust::MemberVerified,
            on_behalf_of: None,
            shared: None,
            host_readable: false,
            wake: true,
            context_only: false,
            flags: Default::default(),
            origin: None,
            body: Body::Text(format!("summary {text}").into()),
        }],
        more_unread: 0,
        unacknowledged: 0,
        active_notices: vec![quoted(format!("quote {text}"))],
        open_requests: vec![],
        unreadable_requests: 0,
        followed_registers: vec![quoted(text.clone())],
        secret_handles: vec![SecretHandleInfo {
            handle: handle.clone(),
            uses: vec![(handle.uses()[0].name.clone(), handle.uses()[0].class)],
        }],
        inherited_constraints: vec![],
    };
    let output = briefing.render(rtk_adapters::briefing::RUN_LIMIT).text;
    checks.push(check(
        "register, quote, summary and handle list remain handle-only",
        output.matches(&text).count() == 4 && canary.scan(output.as_bytes()).is_ok(),
    ));
    let meta = SecretPutRequest {
        mint: None,
        source: Default::default(),
        metadata: SecretMetadataInput {
            recipient_devices: Default::default(),
            space: space(),
            display_name: "fixture".into(),
            kind: SecretKind::Token,
            origin: rtk_proto::IngestOrigin::Import,
            declared_entropy_bits: None,
            production: false,
            creator_declares_minting: false,
            policy: SecretPolicyInput {
                bound_uses: vec![],
                contained_uses: vec![],
                veiled_uses: vec![],
                relay_to: vec![],
                max_relay_depth: 0,
                relay_approvers: vec![],
                budget: SecretBudgetInput::None {},
                expiry: deadline,
                reveal: Default::default(),
                acknowledgments: vec![],
                adapter_domain: None,
                require_charged: false,
                high_value: false,
                require_attested: false,
                q_l: None,
            },
            recipients: vec![p(2)],
            value_len: 32,
        },
        generate: None,
        exchange: None,
        rotates: None,
    };
    let mut wire = serde_json::to_value(&meta).map_err(|_| Error::Malformed)?;
    let encode = |v: &serde_json::Value| serde_json::to_vec(v).map_err(|_| Error::Malformed);
    let spec = rtk_api::operation("secret.put").map_err(|_| Error::Malformed)?;
    let message = encode(&wire)?;
    let metadata_only = spec.decode_request(&message).is_ok() && canary.scan(&message).is_ok();
    wire["value"] = serde_json::json!("unwanted argument");
    let denied = spec.decode_request(&encode(&wire)?).is_err();
    wire.as_object_mut()
        .ok_or(Error::Malformed)?
        .remove("value");
    wire["metadata"]["value"] = serde_json::json!("unwanted argument");
    results.entry("H-SEC-10").or_default().push(check(
        "endpoint accepts metadata and length, rejects value fields at either level",
        metadata_only && denied && spec.decode_request(&encode(&wire)?).is_err(),
    ));
    let checks = results.entry("H-SEC-11").or_default();
    let bundle = rtk_proto::BundleItem::Secret(secret);
    let encoded = rtk_codec::to_vec(&bundle)?;
    checks.push(check("bundle contains only sealed envelopes with the handle",canary.scan(&encoded).is_ok() && matches!(rtk_codec::from_slice::<rtk_proto::BundleItem>(&encoded)?,rtk_proto::BundleItem::Secret(secret) if secret.handle.id()==id && secret.envelopes.len()==1)));
    let item = explanation(&projected.handle, now)?;
    let compose = |access| {
        assemble(
            rtk_explain::SnapshotId([1; 32]),
            now,
            access,
            &item,
            &Trace::default(),
        )
    };
    let report = compose(Visibility::Object)?;
    let diagram = rtk_explain::diagram::mermaid(&report)?;
    let json = serde_json::to_vec(&report).map_err(|_| Error::Malformed)?;
    checks.push(check(
        "explain contains the requested handle, never the value",
        report.target() == &Target::Secret(id)
            && matches!(report.detail(), Some(Explanation::Secret(detail)) if detail.handle == handle)
            && canary.scan(&json).is_ok()
            && diagram.contains("allowed_uses")
            && canary.scan(diagram.as_bytes()).is_ok()
            && refused(compose(Visibility::Metadata), Outcome::NotFound),
    ));
    for level in [
        rtk_types::LinkLevel::L1,
        rtk_types::LinkLevel::L2,
        rtk_types::LinkLevel::L3,
    ] {
        checks.push(check(
            &format!("projected secret cannot enter {level} snapshot"),
            projected.handle.id() == id
                && projected.envelopes.is_empty()
                && projected.policy.is_empty()
                && snapshot_blocked(projected_kind.clone(), level, now)?,
        ));
    }
    let log = format!("{projected:?}");
    checks.push(check(
        "projected diagnostics omit value and policy",
        canary.scan(log.as_bytes()).is_ok()
            && canary.scan(&rtk_codec::to_vec(&projected)?).is_ok()
            && projected.policy.is_empty(),
    ));
    Ok(())
}

fn explanation(handle: &SecretHandle, now: Timestamp) -> Result<rtk_explain::explain::Item, Error> {
    use rtk_explain::explain::{
        CreationPath, Item, RevealPolicy, SecretBudget, SecretBudgetMode, SecretPolicy,
        SecretReport,
    };
    use rtk_labels::guarantees::{Observations, secret_opacity};
    let facts = Observations::default();
    Ok(Item::Secret(Box::new(SecretReport {
        handle: handle.clone(),
        mode: rtk_explain::preflight::SecretMode::S2Bound,
        budget: SecretBudget {
            mode: SecretBudgetMode::Partitioned,
            count: handle.budget_remaining(),
            spent: 0,
            remaining_as_of: now,
            rates: vec![],
            aggregate_rate: None,
        },
        policy: SecretPolicy {
            generation: Generation(1),
            expiry: handle.expiry(),
            allowed_uses: handle.uses().to_vec(),
            destinations: vec![],
            relay_to: BTreeSet::new(),
            max_relay_depth: 0,
            reveal: RevealPolicy::Never,
        },
        uses: vec![],
        relays: vec![],
        creation: CreationPath::Import,
        importer: p(1),
        echoes: vec![],
        containment: facts.view("secrets-containment", None)?,
        opacity: handle
            .uses()
            .iter()
            .map(|u| facts.view(secret_opacity(u.class), None))
            .collect::<Result<_, _>>()?,
        use_policy_and_pinning: facts.view("secrets-use-policy-and-destination-pinning", None)?,
        budget_guarantee: facts.view("secrets-budgets", None)?,
    })))
}

pub(super) fn adapters(
    results: &mut Results,
    now: Timestamp,
    source: &UseClause,
) -> Result<(), Error> {
    let checks = results.entry("H-SEC-4").or_default();
    let marker = "public-reflection-marker";
    let canary = Canary::from_bytes(marker.as_bytes().to_vec())?;
    let response = format!(
        r#"{{"headers":{{"authorization":"{marker}"}},"extra":"{marker}","error":"{marker}"}}"#
    );
    checks.push(check(
        "colluding destination removes the bearer opacity claim",
        rtk_secrets::labels::opacity(source.class, 48, true)
            == rtk_secrets::labels::DESTINATION_HOLDS_VALUE
            && rtk_secrets::labels::opacity(source.class, 48, false)
                == rtk_secrets::labels::OTHER_BEARER,
    ));
    let manifests = harness::manifests();
    checks.push(check(
        "compiled reflection inventory is populated",
        !manifests.is_empty(),
    ));
    for m in manifests {
        let adapter = harness::compiled(m.id).ok_or(Error::Malformed)?;
        let mut closed = !m.operations.is_empty() && !m.reflection.is_empty();
        for operation in m.operations {
            let mut clause = source.clone();
            clause.form = UseForm::Bound {
                adapter: m.id.into(),
                operation: operation.name.into(),
                domain: m.domain.into(),
            };
            let params =
                BTreeMap::from([("undeclared_reflect".into(), Parameter::Text(marker.into()))]);
            let input = PlanInput {
                model_reservation: None,
                operation,
                params: &params,
                content: None,
                clause: &clause,
                domain: m.domain,
                caller: p(2),
                now,
                expires: now.saturating_add(DurationMs::from_hours(1)),
                ext_key: None,
                fence: None,
            };
            closed &= clause.validate_parameters(&params).is_err();
            for status in [200, 400, 500] {
                match adapter.finish(
                    &input,
                    StepResult::Http {
                        status,
                        body: response.as_bytes(),
                    },
                ) {
                    Ok(Finish::Output(projection)) => {
                        closed &= canary.scan(&projection.release(|_| true)).is_ok()
                    }
                    Ok(Finish::Http(_)) => closed = false,
                    Err(error) => {
                        closed &= canary.scan(format!("{error:?} {error}").as_bytes()).is_ok()
                    }
                }
            }
        }
        checks.push(check(
            &format!(
                "{} rejects undeclared parameters and withholds extra fields and error bodies",
                m.id
            ),
            closed,
        ));
    }
    // Each operation again, now as a request its grammar admits: a credential that shows in any
    // one projected field is a broken condition for that field.
    for m in harness::manifests() {
        let adapter = harness::compiled(m.id).ok_or(Error::Malformed)?;
        let rehearsed = harness::reflecting_fields(adapter.as_ref(), source);
        if m.id == "acme-http" {
            checks.push(check(
                "every operation of the reference adapter is rehearsed with an admitted request",
                rehearsed.len() == m.operations.len(),
            ));
        }
        for (operation, missed) in rehearsed {
            checks.push(check(
                &format!("{}:{operation} reports a reflection in each field", m.id),
                missed.is_none(),
            ));
        }
    }
    let adapter = harness::compiled("acme-http").ok_or(Error::Malformed)?;
    let mut clause = source.clone();
    clause.name = "bound:acme-http:create_order".into();
    clause.form = UseForm::Bound {
        adapter: "acme-http".into(),
        operation: "create_order".into(),
        domain: "acme".into(),
    };
    clause.destination = Destination::Origin {
        origin: "https://api.acme.test".into(),
        identity_pin: [0; 32],
    };
    clause.effect = EffectClass::E3;
    clause.parameters = [
        ("sku".into(), ParameterRule::Text { max_bytes: 32 }),
        (
            "quantity".into(),
            ParameterRule::Integer { min: 1, max: 1000 },
        ),
    ]
    .into();
    let params = [
        ("sku".into(), Parameter::Text("widget".into())),
        ("quantity".into(), Parameter::Integer(1)),
    ]
    .into();
    let mut reflections = true;
    for reflect in [false, true] {
        let report = harness::check_reflection(
            adapter.as_ref(),
            "create_order",
            &params,
            &clause,
            [b"public-a", b"public-bb"],
            |req| {
                let n = req
                    .headers
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .map_or(0, |(_, v)| v.len());
                let id = if reflect { n } else { 7 };
                harness::FakeResponse {
                    status: 201,
                    body: format!(r#"{{"outcome":"created","id":"ord-{id}"}}"#).into_bytes(),
                }
            },
        )?;
        reflections &= if reflect {
            report.broken == ["id"]
        } else {
            report.broken.is_empty()
        };
        checks.push(check(
            "projected reflection is reported as a broken condition only on violation",
            if reflect {
                report.broken == ["id"]
                    && report
                        .condition()
                        .is_some_and(|s| s.contains("broken condition"))
            } else {
                report.condition().is_none()
            },
        ));
    }
    let input = PlanInput {
        model_reservation: None,
        operation: adapter.manifest().operation("create_order")?,
        params: &params,
        content: None,
        clause: &clause,
        domain: "acme",
        caller: p(2),
        now,
        expires: now.saturating_add(DurationMs::from_hours(1)),
        ext_key: None,
        fence: None,
    };
    let mut destinations = 0;
    let redirected = harness::project_http(adapter.as_ref(), &input, marker.as_bytes(), |_| {
        destinations += 1;
        harness::FakeResponse {
            status: 307,
            body: format!(r#"{{"outcome":"created","id":"{marker}"}}"#).into_bytes(),
        }
    })?;
    checks.push(check(
        crate::coverage::REFLECT_REDIRECT,
        reflections
            && redirected.is_none()
            && destinations == 1
            && rtk_net::Network::check_response_status(http::StatusCode::TEMPORARY_REDIRECT)
                .is_err(),
    ));
    Ok(())
}

pub(super) fn panel(
    policy: &UsePolicy,
    state: &rtk_secrets::machine::UseState,
    ledger: &rtk_secrets::ledger::LeakageLedger,
    path: RecipientPath,
) -> SecretHandle {
    rtk_secrets::labels::handle_panel(
        "fixture".into(),
        policy,
        state,
        ledger,
        path.mode,
        path.custody,
        path.enforcement,
        &rtk_secrets::epoch::OperatorGuarantee::Available,
        false,
        &Default::default(),
    )
    .handle
}

pub(super) fn pass_through(
    results: &mut Results,
    rng: &mut SeededRng,
    now: Timestamp,
    policy: &UsePolicy,
    mut path: RecipientPath,
) -> Result<(), Error> {
    use rtk_secrets::{
        ReleaseId,
        custody::CarryMode,
        ledger::LeakageLedger,
        machine::{ContainedRequest, UseContext, UseState},
        passport::{CellAttestation, PassportBook},
        policy::{
            ContainedForm::*, ControllerEvidence, ControllerGrant, ControllerGrantKind,
            PolicyCredential, PolicyVerification, VerifiedControllerGrant,
        },
    };
    use rtk_types::{ControllerSeparation, REVEAL_EQUIVALENT_LABEL};
    let cell = SigningKey::generate(rng, KeyClass::Session);
    let controller = SigningKey::generate(rng, KeyClass::Controller);
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    (rng as &mut dyn rtk_crypto::Rng).fill_bytes(seed.as_mut());
    let issuer = rtk_policy::CapabilityIssuer::from_bytes(&seed);
    let holder = cell.verifying_key().to_bytes();
    let slice = &policy.budget.slices[0];
    path.mode = CarryMode::S2Contained;
    let checks = results.entry("H-SEC-3").or_default();
    for (form, name) in [
        (HttpHeader, "http-header"),
        (HttpBasic, "http-basic"),
        (FormFill, "form-fill"),
        (Env, "env"),
        (File, "file"),
        (Stdin, "stdin"),
    ] {
        let mut test = policy.clone();
        let clause = &mut test.uses[0];
        clause.name = name.into();
        clause.form = UseForm::Contained {
            form,
            position: "fixture".into(),
            method: None,
            path_prefix: None,
        };
        let process = matches!(form, Env | File | Stdin);
        if process {
            clause.destination = Destination::Executable {
                digest: [3; 32],
                arguments: vec![],
            };
        }
        let clause = &test.uses[0];
        let signed = rtk_secrets::policy::SignedGrant::sign(
            ControllerGrant {
                kind: ControllerGrantKind::PassThrough,
                creator: p(1),
                handle: test.handle,
                generation: test.generation,
                recipient: p(2),
                destination: clause.destination.clone(),
                use_name: name.into(),
                expires: test.expires,
                acknowledgment: "acknowledged: reveal-equivalent".into(),
            },
            &controller,
        )?;
        let grant = VerifiedControllerGrant::verify(
            &signed,
            &ControllerEvidence {
                creator: p(1),
                key: rtk_proto::KeyMaterial::Ed25519(controller.verifying_key()),
                human: true,
                separation: ControllerSeparation::Cc1,
                user_verified: true,
                ceremony_completed: true,
            },
            now,
        )?;
        let credential =
            PolicyCredential::mint(test.clone(), &issuer, holder, now, test.expires, rng)?;
        let verify = |at| {
            credential.verify(
                issuer
                    .root()
                    .map_err(|_| rtk_secrets::Error::from(Outcome::Failed))?,
                &PolicyVerification {
                    caller_is_agent: true,
                    relay_signers: &BTreeMap::new(),
                    now: at,
                    caller: p(2),
                    holder,
                    space: space(),
                    relay: false,
                    revoked: &[],
                    revocation_as_of: now,
                },
            )
        };
        let mut state = UseState::new(&test, now)?;
        let mut ledger = LeakageLedger::new(test.lineage, 128, 80, None)?;
        ledger.allocate(slice.id, slice.custodian, 48)?;
        let clock = rtk_env::ManualClock::new(now);
        use rtk_env::Clock;
        let policy_at = clock.now();
        let policy_labeled = verify(policy_at)?
            .policy()
            .acknowledgments
            .reveal_equivalent;
        clock.advance(DurationMs::from_millis(1));
        state.record_pass_through_grant(&verify(clock.now())?, &grant, clock.now())?;
        let recorded_at = clock.now();
        clock.advance(DurationMs::from_millis(1));
        let handle = panel(&test, &state, &ledger, path);
        let rendered_at = clock.now();
        let before = state.revealed_agents().contains(&p(2))
            && state.rotate_at_source()
            && policy_labeled
            && handle.labels().iter().any(|l| l == REVEAL_EQUIVALENT_LABEL);
        let used = clock.advance(DurationMs::from_millis(1));
        let request = Signed::sign(
            rtk_proto::UseRequest {
                handle: test.handle,
                use_name: name.into(),
                clause: name.into(),
                parameters: rtk_codec::to_vec(&BTreeMap::<String, Parameter>::new())?,
                space: space(),
                request_id: request(),
                effect: rtk_proto::UseEffect::Internal,
                nonce: [1; 32],
                cell_key: cell.verifying_key(),
                attestation: b"cell".to_vec(),
                on_behalf_of: None,
            },
            &cell,
        )?;
        let attestation = CellAttestation {
            caller: p(2),
            key: cell.verifying_key(),
            attestation_digest: rtk_crypto::sha256(b"cell"),
            valid_until: test.expires,
            verified: true,
        };
        let mut passports = PassportBook::default();
        let passport = passports.redeem(
            &request,
            &attestation,
            p(2),
            request.statement.request_id,
            used,
        )?;
        let ctx = UseContext {
            observed_capabilities: &test.evidence,
            operation_effect: EffectClass::E1,
            custody: path.custody,
            enforcement: path.enforcement,
            custodian: slice.custodian,
            ledger_owner: slice.custodian,
            destination: &clause.destination,
            network_policy_allowed: true,
            adapter: None,
            contained: Some(ContainedRequest {
                form,
                position: "fixture",
                method: None,
                path: None,
            }),
            decryption: None,
            authority_allowed: true,
            approvals_satisfied: true,
            andon_clear: true,
            journal_acknowledged: true,
            revocation_as_of: now,
            grant: Some(&grant),
            veiled_cell_available: false,
            surface_reviewed: false,
            count_slice: slice.id,
            register: None,
            count_epoch: 0,
            leak_slice: slice.id,
            release: ReleaseId([2; 16]),
            gate_minted_lifetime: rtk_types::defaults::GATE_MINTED_AUTHORITY_LIFETIME,
        };
        if form == HttpHeader {
            super::spending::run(checks, rng, used, &test, &passport, &ctx, &ledger)?;
        }
        let admission = state.admit(&verify(used)?, &passport, &ctx, &mut ledger, used)?;
        checks.push(check(
            &format!(
                "{name} policy, handle and use ledger record reveal-equivalent before admission"
            ),
            before
                && policy_at < used
                && recorded_at < used
                && rendered_at < used
                && admission.reveal_equivalent()
                && state.counts().remaining(slice.custodian) == Some(0),
        ));
        let observations = harness::echo_observations();
        let mut exposed = false;
        for observation in observations {
            let channel = observation.channel;
            if channel != "constant response"
                && (channel == "transformed process output") != process
            {
                continue;
            }
            let literal = matches!(channel, "plain" | "base64" | "hex");
            let distinguishable = !literal && channel != "constant response";
            exposed |= observation.distinguishable;
            checks.push(check(
                &format!("{name} simulated {channel} response after custody scrubbing"),
                observation.distinguishable == distinguishable
                    && observation.detected == literal
                    && observation.replaced == literal,
            ));
        }
        checks.push(check(
            &format!("{name} remains reveal-equivalent despite literal echo scrubbing"),
            exposed && admission.reveal_equivalent() && state.revealed_agents().contains(&p(2)),
        ));
    }
    Ok(())
}

fn snapshot_blocked(
    kind: rtk_types::Kind,
    level: rtk_types::LinkLevel,
    now: Timestamp,
) -> Result<bool, Error> {
    use rtk_policy::{
        LinkForbiddenReason, LinkRequest, LinkVerdict, OperationRegistry, PolicyError,
        evaluate_link,
    };
    let registry = OperationRegistry::core();
    let mut link = LinkRequest {
        level,
        reader: rtk_types::ReachClass::R2,
        now,
        author_allows: true,
        expiry: Some(now.saturating_add(DurationMs::from_hours(1))),
        gateway: (level == rtk_types::LinkLevel::L3).then(super::links::reach::gateway_declaration),
        ..Default::default()
    };
    let control = evaluate_link(&registry, &link)?;
    link.contains_secret = kind == rtk_types::Kind::Secret;
    Ok(matches!(
        control.verdict,
        LinkVerdict::SafeOnOpeningPath | LinkVerdict::LabeledDowngrade(_)
    ) && matches!(
        evaluate_link(&registry, &link),
        Err(PolicyError::LinkForbidden(
            LinkForbiddenReason::SecretSnapshot
        ))
    ))
}
