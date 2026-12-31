//! Admission history and plaintext service disclosures (§3.4–3.5, §21.2 H-ADM-2 and H-ADM-4).
use super::*;
use rtk_labels::{
    Epoch, LabelHistory,
    inventory::{
        AdmissionProvenance, Destination, DestinationId, DestinationKind, Member, Placement,
    },
    labels::{AdmissionPolicy, JoinPath, Position, evaluate},
};
use rtk_types::{ClientClass, CustodianClass, KeyCustody, OperatingParty};

pub(super) fn run(results: &mut Results, key: &SigningKey, now: Timestamp) -> Result<(), Error> {
    let expiry = now.saturating_add(DurationMs::from_secs(1));
    let mut labels = label_input(now);
    labels.admission = AdmissionPolicy::Open;
    labels.join_links.push(JoinPath {
        approve_on_redeem: false,
        expires_at: expiry,
    });
    labels.roster.push(Member {
        certificate: rtk_proto::DeviceCertificate {
            device: d(1),
            principal: p(1),
            device_key: key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: rtk_proto::Admitter::RecoverySigner(p(1)),
            issued_at: now,
        },
        custodian_class: CustodianClass::Sc1,
        admission: AdmissionProvenance::new(Epoch(1), "open".into(), false, false),
    });
    let mut history = LabelHistory::new();
    history.advance(
        Position {
            epoch: Epoch(1),
            seq: Seq(1),
        },
        Generation(1),
        &labels,
        now,
    )?;
    labels.admission = AdmissionPolicy::HostIndependent;
    history.advance(
        Position {
            epoch: Epoch(2),
            seq: Seq(2),
        },
        Generation(2),
        &labels,
        expiry,
    )?;
    let retained = history
        .current()
        .is_some_and(|r| r.decision.label == ConfidentialityLabel::OpenSealed);
    labels.roster.clear();
    history.advance(
        Position {
            epoch: Epoch(3),
            seq: Seq(3),
        },
        Generation(3),
        &labels,
        expiry,
    )?;
    results.insert(
        "H-ADM-2",
        vec![
            check(
                "the admission survives policy tightening and link expiry",
                retained,
            ),
            check(
                "only removing the member closes this path",
                history
                    .current()
                    .is_some_and(|r| r.decision.label == ConfidentialityLabel::HostConfidential),
            ),
            check(
                "the open epoch is still in the history",
                history
                    .ranges()
                    .first()
                    .is_some_and(|r| r.decision.label == ConfidentialityLabel::OpenSealed),
            ),
        ],
    );

    let host: OperatingParty = "broker".parse().map_err(|_| Error::Malformed)?;
    let checks = results.entry("H-ADM-4").or_default();
    for (name, kind) in [
        ("credential proxy", DestinationKind::CredentialProxy),
        (
            "custodian",
            DestinationKind::SecretCustodian {
                class: CustodianClass::Sc1,
            },
        ),
        (
            "bridge",
            DestinationKind::Bridge {
                mode: rtk_proto::BridgeMode::Mirror,
                platform: "chat".into(),
            },
        ),
        ("gateway", DestinationKind::Gateway),
    ] {
        for declared in [true, false] {
            let mut input = label_input(now);
            input.host_parties.insert(host.clone());
            let mut service = Destination {
                id: DestinationId([0; 16]),
                name: name.into(),
                kind: kind.clone(),
                placement: Placement::Service {
                    operator: declared.then(|| host.clone()),
                    infrastructure: None,
                },
            };
            service.id = service.expected_id()?;
            input.plaintext_services.push(service);
            let decision = evaluate(&input, now);
            checks.push(check(
                &format!("{name} named as host-operated (operator declared: {declared})"),
                decision.label == ConfidentialityLabel::Sealed
                    && decision.render().contains(&format!("host-operated {name}")),
            ));
        }
    }
    Ok(())
}

/// H-ADM-3 (§13.5, §21.2): the host itself redeems a bearer join link and is admitted by nothing
/// but the link. `request` is the Add that would answer an ordinary invitation of its device.
pub(super) fn host_redeems(
    results: &mut Results,
    rng: &mut SeededRng,
    now: Timestamp,
    request: &rtk_identity::AdmissionRequest,
    host: &SigningKey,
    policy: &rtk_identity::EndpointAdmissionPolicy,
) -> Result<(), Error> {
    use rtk_links::{LinkVerb, machine, ticket};
    let creator = &request.committer_certificate.statement;
    let device = &request.certificate.statement;
    let expiry = now.saturating_add(DurationMs::from_mins(10));
    let authority = machine::CreationAuthority {
        rights: [
            rtk_policy::Right::new("link:create:*")?,
            rtk_policy::Right::new("invite")?,
        ]
        .into(),
        level_enabled: true,
        creator_active: true,
        creator_revocation_ids: vec![creator.device_key.to_bytes().to_vec()],
        source_label: request.label,
        ceiling_at: None,
        locked: false,
        gateway_accepted: false,
        approved_scope: None,
        confirmed_scope: None,
    };
    let registry = rtk_policy::OperationRegistry::core();
    // Redeem a link and answer it with the host's own consent to that redemption.
    let mut redeem = |approve_on_redeem| -> Result<_, Error> {
        let id = rtk_types::LinkId::from_bytes([u8::from(approve_on_redeem) + 90; 16]);
        let plan = super::links::prepare(
            machine::CreateSpec {
                id,
                creator: creator.principal,
                device: creator.device,
                space: request.space,
                ledger: machine::handle_ledger(id),
                level: rtk_types::LinkLevel::L1,
                verb: LinkVerb::JoinGuest,
                mode: None,
                expiry: Some(expiry),
                uses: None,
                sources: Vec::new(),
                gateway: None,
                shortener: None,
                approve_on_redeem,
                join_target: Some(machine::JoinTarget::Space),
                guest_threads: [rtk_types::ThreadId::from_bytes([7; 16])].into(),
                enrollment_org: None,
                receiver: None,
                reader: rtk_types::ReachClass::R3,
                admission_key: None,
            },
            &authority,
            now,
            &registry,
        )?;
        let link = plan.declaration();
        let redemption = ticket::Redemption::sign(
            link.link,
            device.principal,
            device.device,
            Some(request.key_package_ref),
            now,
            host,
            rng,
        )?;
        let mut consent = request
            .join_consent
            .as_ref()
            .ok_or(Error::Malformed)?
            .consent()
            .clone();
        consent.redemption = Some(ticket::consent_digest(link, &redemption.statement)?);
        let mut answer = request.clone();
        answer.join_consent = Some(rtk_identity::VerifiedJoinConsent::verify(
            &rtk_identity::sign_join_consent(consent, host)?,
            device,
            request.space,
            request.key_package_ref,
            creator.principal,
            now,
        )?);
        Ok(ticket::approve_join(
            link,
            &redemption,
            &answer,
            policy,
            None,
            None,
            now,
        ))
    };
    let checks = results.entry("H-ADM-3").or_default();
    checks.push(check(
        "a link with approval admits no host that merely redeems it",
        refused(redeem(true)?, Outcome::NotAdmitted),
    ));
    let grant = redeem(false)?;
    checks.push(check("the host redeems the bearer link", grant.is_ok()));
    let Ok(grant) = grant else {
        return Ok(());
    };
    let mut labels = label_input(now);
    labels.join_links.push(JoinPath {
        approve_on_redeem: false,
        expires_at: expiry,
    });
    labels.roster.push(Member {
        certificate: device.clone(),
        custodian_class: CustodianClass::Sc1,
        admission: AdmissionProvenance::new(
            Epoch(1),
            "join link".into(),
            !grant.host_satisfiable_admission,
            false,
        ),
    });
    checks.push(check(
        "its membership keeps the space open-sealed after the link has lapsed",
        [now, expiry]
            .into_iter()
            .all(|at| evaluate(&labels, at).label == ConfidentialityLabel::OpenSealed),
    ));
    Ok(())
}
