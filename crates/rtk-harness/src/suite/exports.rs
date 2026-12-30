//! §23.3. Follow an admitted author's signed message through consent changes and export gates.
use super::*;
use rtk_identity::{
    AdmissionRequest, EndpointAdmissionPolicy, MembershipLock, validate_add_commit,
};
use rtk_policy::{
    ConsentProjection, DerivativeExportDecision as Decision, DerivativeKind, ProjectionStore,
    evaluate_derivative_export_kind,
};
use rtk_proto::{ConsentAction, ConsentManifest, DerivativeValue, PrincipalKind};
use rtk_types::{LinkLevel, Param, RegistrationId};

mod consent;

pub(super) fn run(
    checks: &mut Checks,
    add: &AdmissionRequest,
    policy: &EndpointAdmissionPolicy,
    member: &SigningKey,
    rng: &mut SeededRng,
    now: Timestamp,
) -> Result<(), Error> {
    let lock = match add.lock {
        MembershipLock::Pair { .. } => "direct",
        MembershipLock::BridgedPair { .. } => "bridged-pair",
        _ => return Err(Error::Malformed),
    };
    let cert = &add.certificate.statement;
    let class = cert.client_class.as_str();
    let accepted = validate_add_commit(add, policy, now)?;
    let opened = super::retention::export_source(rng, now, member, cert)?;
    if opened.header().statement.sender_device != accepted.device()
        || opened.header().statement.space != add.space
    {
        return Err(Error::Malformed);
    }
    let author = cert.principal;
    let (live, reverted) = consent::loosening(author, &add.device_set, rng, now)?;
    let decision = |manifest: &ConsentManifest, action| {
        rtk_policy::evaluate_private_consent(
            manifest
                .issued_at
                .saturating_add(DurationMs::from_millis(1)),
            Some(manifest),
            action,
            &rtk_policy::ConsentWorld::default(),
            PrincipalKind::Human,
            None,
        )
    };
    let attachment = RegistrationId::from_bytes([11; 16]);
    let projection = |manifest: &ConsentManifest| ConsentProjection {
        principal: manifest.principal,
        space: opened.header().statement.space,
        cg: manifest.version,
        value: if decision(manifest, ConsentAction::Derivatives).is_allow() {
            DerivativeValue::Allow
        } else {
            DerivativeValue::Deny
        },
        bridge_attachments: [attachment].into(),
        published_at: manifest.issued_at,
        bridge_threads: Default::default(),
    };
    let mut projections = ProjectionStore::default();
    projections.accept(projection(&live))?;
    let limit = DurationMs::from_secs(60);
    let edge = live.issued_at.saturating_add(limit);
    let stale = edge.saturating_add(DurationMs::from_millis(1));
    let export = |store: &ProjectionStore, time, kind, registration, freshness| {
        evaluate_derivative_export_kind(
            time,
            author,
            add.space,
            &opened.body().derivative_policy,
            store,
            kind,
            registration,
            freshness,
        )
    };
    let mut restored = projections.clone();
    restored.accept(projection(&reverted))?;
    let rollback = reverted.version > live.version
        && restored.accept(projection(&live)).is_err()
        && export(
            &restored,
            reverted.issued_at,
            DerivativeKind::Snapshot,
            None,
            limit,
        ) == Ok(Decision::Denied)
        && export(&projections, edge, DerivativeKind::Snapshot, None, limit)
            == Ok(Decision::Allowed);
    checks.push(check(crate::coverage::EXTERNAL_ROLLBACK, rollback));
    let (evidence, recipient) = super::access::recipient();
    let deliver = |manifest: &ConsentManifest, path| -> Result<(), Outcome> {
        let action = ConsentAction::Secrets;
        if let Some(refusal) = decision(manifest, action).sender_outcome(action) {
            return Err(refusal);
        }
        rtk_secrets::custody::check_recipient(&evidence, path).map_err(|e| e.outcome())
    };
    use rtk_secrets::custody::{CarryMode, Custody, RecipientPath};
    use rtk_types::CustodianClass;
    for (form, mode) in [
        ("secret.s2.bound", CarryMode::S2Bound),
        ("secret.s2.contained", CarryMode::S2Contained),
    ] {
        for sc in [
            CustodianClass::Sc1,
            CustodianClass::Sc2,
            CustodianClass::Sc3,
        ] {
            let path = RecipientPath {
                mode,
                agent: false,
                custody: Custody {
                    class: sc,
                    ..recipient.custody
                },
                ..recipient
            };
            let expected = if sc == CustodianClass::Sc3 {
                Err(Outcome::UnsupportedForRecipient)
            } else {
                Ok(())
            };
            let passed = deliver(&live, path) == expected
                && deliver(&reverted, path) == Err(Outcome::DeclinedByRecipientPolicy);
            let source = format!("H-ADM-7/{lock}/{class}/delivery/{form}/{sc}");
            checks.push(check(&source, passed));
        }
    }
    let mut record = |name: &str, age: &str, passed: bool| {
        checks.push(check(
            &format!("H-ADM-7/{lock}/{class}/{name}/{age}"),
            passed && rollback,
        ));
    };
    for (age, at) in [("fresh", edge), ("stale", stale)] {
        let bridge = || DerivativeKind::Bridge {
            platform: "slack".into(),
            thread: None,
        };
        let result = export(&projections, at, bridge(), Some(attachment), limit);
        let bridge_ok = if at == edge {
            result == Ok(Decision::Allowed)
                && export(&projections, at, bridge(), None, limit) == Ok(Decision::Withheld)
        } else {
            refused(result, Outcome::PolicyStaleSyncRequired)
        };
        let relaxed =
            freshness_limit(Param::ConsentFreshness)?.saturating_add(DurationMs::from_millis(1));
        record(
            "mirror",
            age,
            bridge_ok
                && refused(
                    export(&projections, at, bridge(), Some(attachment), relaxed),
                    Outcome::BoundViolated {
                        parameter: Param::ConsentFreshness,
                    },
                ),
        );
    }
    let source = locate(opened.annotation().statement.message_ref(), rng)?;
    let registry = rtk_policy::OperationRegistry::core();
    for (level, reader) in crate::coverage::SNAPSHOTS {
        use rtk_links::machine::{
            CreateSpec, CreationAuthority, NamedGateway, SnapshotSource, prepare,
        };
        let id = rtk_links::urls::new_link_id(rng);
        let creator = &add.committer_certificate.statement;
        let authority = CreationAuthority {
            rights: [
                rtk_policy::Right::new("link:create:*")?,
                rtk_policy::Right::new("declassify")?,
            ]
            .into(),
            level_enabled: true,
            creator_active: true,
            creator_revocation_ids: vec![creator.device_key.to_bytes().to_vec()],
            source_label: add.label,
            ceiling_at: None,
            locked: true,
            gateway_accepted: true,
            approval_required: false,
            approved_scope: None,
            confirmed_scope: None,
        };
        let plan = |store: &ProjectionStore, time| -> Result<_, Error> {
            let decision = export(store, time, DerivativeKind::Snapshot, None, limit)?;
            let spec = CreateSpec {
                id,
                creator: creator.principal,
                device: creator.device,
                space: add.space,
                ledger: rtk_links::machine::handle_ledger(id),
                level,
                verb: rtk_links::LinkVerb::View,
                mode: Some(rtk_links::RetrievalMode::Repeatable),
                expiry: None,
                uses: None,
                sources: vec![SnapshotSource {
                    message: source,
                    kind: opened.header().statement.kind.clone(),
                    derivative_allowed: decision == Decision::Allowed,
                    per_principal_burn: false,
                    burn_at: Some(now.saturating_add(DurationMs::from_days(1))),
                    ceiling_at: None,
                }],
                gateway: (level == LinkLevel::L3).then(|| NamedGateway {
                    principal: p(4),
                    origin: "https://gateway.example".into(),
                    declaration: super::links::reach::gateway_declaration(),
                }),
                shortener: None,
                approve_on_redeem: false,
                join_target: None,
                guest_threads: BTreeSet::new(),
                enrollment_org: None,
                receiver: None,
                reader,
                admission_key: None,
            };
            Ok(prepare(spec, &authority, time, &registry)?)
        };
        let live_plan = plan(&projections, edge)?;
        let revoked_plan = plan(&restored, reverted.issued_at)?;
        let declaration = live_plan.declaration();
        record(
            &format!("{level}/{reader}"),
            "fresh",
            declaration.level == level
                && declaration.skipped.is_empty()
                && declaration.scope
                    == rtk_proto::ApprovalScope::Resolved(vec![(source.seq, source.header_digest)])
                && revoked_plan.declaration().skipped == [source]
                && revoked_plan.declaration().scope == rtk_proto::ApprovalScope::Resolved(vec![])
                && refused(plan(&projections, stale), Outcome::PolicyStaleSyncRequired),
        );
    }
    Ok(())
}

pub(super) fn locate(reference: MessageRef, rng: &mut SeededRng) -> Result<MessageRef, Error> {
    use rtk_links::locator::{
        LocatorKey, LocatorKind, LocatorTarget, Resolution, TargetState, native, parse, resolve,
    };
    let key = LocatorKey::generate(rng);
    let target = LocatorTarget {
        space: reference.space,
        kind: LocatorKind::Message,
        seq: reference.seq,
        header_digest: reference.header_digest,
    };
    let locator = parse(&native(&key.seal(&target, rng)?))?;
    let state = TargetState {
        target,
        visible: true,
        burned: false,
        header_digest: reference.header_digest,
        superseded: false,
    };
    if !refused(resolve(&locator, &[], &state), Outcome::NotVisible)
        || resolve(&locator, std::slice::from_ref(&key), &state)? != Resolution::Resolved
    {
        return Err(Error::Malformed);
    }
    let opened = key.open(&locator)?;
    Ok(MessageRef {
        space: opened.space,
        seq: opened.seq,
        header_digest: opened.header_digest,
    })
}
