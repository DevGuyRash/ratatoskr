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
