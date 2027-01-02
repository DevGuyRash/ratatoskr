use proptest::prelude::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_identity::*;
use rtk_proto::{
    Admitter, BindingRole, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision,
    ControllerSet, ControllerSetChange, ControllerStatement, ControllerStatementBody, KeyMaterial,
    Proposal, Signed, rendered_digest,
};
use rtk_types::{
    ClientClass, DurationMs, HasOutcome, KeyCustody, PrincipalId, SecretHandleId, SpaceId,
    Timestamp,
};

fn ids(seed: u8) -> (PrincipalId, rtk_types::DeviceId, SpaceId) {
    (
        PrincipalId::from_bytes([seed; 16]),
        rtk_types::DeviceId::from_bytes([seed.wrapping_add(1); 16]),
        SpaceId::from_bytes([seed.wrapping_add(2); 16]),
    )
}

fn certificate(
    principal: PrincipalId,
    device: rtk_types::DeviceId,
    key: &SigningKey,
    admitted_by: Admitter,
) -> DeviceCertificate {
    DeviceCertificate {
        device,
        principal,
        device_key: key.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by,
        issued_at: Timestamp::from_millis(1),
    }
}

#[test]
fn device_set_requires_an_enrolled_admitter_and_records_the_signer() {
    let mut rng = SeededRng::from_u64(1);
    let (principal, first_id, _) = ids(1);
    let first_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let first = certificate(principal, first_id, &first_key, Admitter::Device(first_id));
    let mut set = DeviceSet::from_initial(
        Signed::sign(first, &first_key).unwrap(),
        &first_key.verifying_key(),
        None,
    )
    .unwrap();
    let second_id = rtk_types::DeviceId::from_bytes([3; 16]);
    let second_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let second = certificate(
        principal,
        second_id,
        &second_key,
        Admitter::Device(first_id),
    );
    let signed = Signed::sign(second, &first_key).unwrap();
    let evidence = rtk_identity::DeviceProof::direct(&signed, &second_key).unwrap();
    set.admit_certificate(
        signed,
        &first_key.verifying_key(),
        &evidence,
        Timestamp::from_millis(2),
    )
    .unwrap();
    assert_eq!(set.active_devices().count(), 2);

    let outsider = SigningKey::generate(&mut rng, KeyClass::Device);
    let third_id = rtk_types::DeviceId::from_bytes([4; 16]);
    let third = certificate(principal, third_id, &outsider, Admitter::Device(third_id));
    let signed = Signed::sign(third, &outsider).unwrap();
    let evidence = rtk_identity::DeviceProof::direct(&signed, &outsider).unwrap();
    assert!(
        set.admit_certificate(
            signed,
            &outsider.verifying_key(),
            &evidence,
            Timestamp::from_millis(2)
        )
        .is_err()
    );

    let removal = DeviceSetRemoval {
        ground: None,
        principal,
        device: second_id,
        removed_at: Timestamp::from_millis(3),
    };
    set.remove(
        Signed::sign(removal, &first_key).unwrap(),
        &first_key.verifying_key(),
    )
    .unwrap();
    assert!(!set.device(second_id).unwrap().is_active());
    assert!(matches!(set.entries()[2].admitted_by, Admitter::Device(id) if id == first_id));
}

#[test]
fn recorded_device_certificate_remains_valid_after_its_admitter_is_removed() {
    let mut rng = SeededRng::from_u64(65);
    let (principal, first_id, _) = ids(230);
    let first_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let mut set = DeviceSet::from_initial(
        Signed::sign(
            certificate(principal, first_id, &first_key, Admitter::Device(first_id)),
            &first_key,
        )
        .unwrap(),
        &first_key.verifying_key(),
        None,
    )
    .unwrap();
    let candidate_id = rtk_types::DeviceId::from_bytes([232; 16]);
    let candidate_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let candidate = certificate(
        principal,
        candidate_id,
        &candidate_key,
        Admitter::Device(first_id),
    );
    let signed_candidate = Signed::sign(candidate, &first_key).unwrap();
    let evidence = rtk_identity::DeviceProof::direct(&signed_candidate, &candidate_key).unwrap();
    set.admit_certificate(
        signed_candidate.clone(),
        &first_key.verifying_key(),
        &evidence,
        Timestamp::from_millis(2),
    )
    .unwrap();
    let removal = DeviceSetRemoval {
        ground: None,
        principal,
        device: first_id,
        removed_at: Timestamp::from_millis(3),
    };
    set.remove(
        Signed::sign(removal, &first_key).unwrap(),
        &first_key.verifying_key(),
    )
    .unwrap();
    assert!(
        set.validate_certificate(
            &signed_candidate,
            &first_key.verifying_key(),
            Timestamp::from_millis(4),
        )
        .is_ok()
    );
}

#[test]
fn admission_verifies_certificate_kt_committer_and_invitee_consent() {
    let mut rng = SeededRng::from_u64(2);
    let (principal, first_id, space) = ids(10);
    let first_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let first = certificate(principal, first_id, &first_key, Admitter::Device(first_id));
    let signed_first = Signed::sign(first, &first_key).unwrap();
    let set =
        DeviceSet::from_initial(signed_first.clone(), &first_key.verifying_key(), None).unwrap();

    let candidate_id = rtk_types::DeviceId::from_bytes([12; 16]);
    let candidate_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let candidate = certificate(
        principal,
        candidate_id,
        &candidate_key,
        Admitter::Device(first_id),
    );
    let signed_candidate = Signed::sign(candidate.clone(), &first_key).unwrap();
    let mut authenticated_candidate_set = set.clone();
    let evidence = rtk_identity::DeviceProof::direct(&signed_candidate, &candidate_key).unwrap();
    authenticated_candidate_set
        .admit_certificate(
            signed_candidate.clone(),
            &first_key.verifying_key(),
            &evidence,
            Timestamp::from_millis(10),
        )
        .unwrap();
    let key_package_ref = KeyPackageRef([32; 32]);
    let inviter = PrincipalId::from_bytes([31; 16]);
    let consent = sign_join_consent(
        JoinConsent {
            space,
            key_package_ref,
            inviter_principal: inviter,
            expiry: Timestamp::from_millis(7_200_000),
            redemption: None,
        },
        &candidate_key,
    )
    .unwrap();
    let verified = VerifiedJoinConsent::verify(
        &consent,
        &candidate,
        space,
        key_package_ref,
        inviter,
        Timestamp::from_millis(10),
    )
    .unwrap();
    let broker = SigningKey::generate(&mut rng, KeyClass::Broker);
    let authorization = Signed::sign(
        CommitterAdmission {
            space,
            candidate_principal: principal,
            committer_principal: principal,
            committer: first_id,
            right: AdmissionRight::Invite,
            key_package_ref,
            policy_generation: 1,
        },
        &first_key,
    )
    .unwrap();
    let request = AdmissionRequest {
        certificate: signed_candidate,
        certificate_signer: first_key.verifying_key(),
        device_set: authenticated_candidate_set,
        kt: KtAdmissionEvidence {
            device: candidate_id,
            device_key: candidate_key.verifying_key(),
            head_at: Timestamp::from_millis(9),
            witness_operators: vec!["Acme".into(), "Other".into()],
            host_operator: None,
            identity_authority_operator: None,
        },
        kt_max_staleness: DurationMs::from_hours(1),
        witness_k: 2,
        committer: authorization,
        policy_generation: 1,
        committer_device_set: set.clone(),
        committer_certificate: signed_first,
        committer_device_key: first_key.verifying_key(),
        label: SpaceLabel::HostConfidential,
        lock: MembershipLock::Pair {
            first: principal,
            second: inviter,
        },
        space,
        key_package_ref,
        inviter_principal: inviter,
        join_consent: Some(verified),
        sequenced_at: Timestamp::from_millis(11),
    };
    let policy = EndpointAdmissionPolicy {
        space,
        generation: 1,
        members: [(first_id, principal)].into_iter().collect(),
        invite_holders: [principal].into_iter().collect(),
        admit_holders: Default::default(),
        approved_joins: Default::default(),
        auto_admit: Default::default(),
    };
    let accepted = validate_add_commit(&request, &policy, Timestamp::from_millis(11)).unwrap();
    assert_eq!(accepted.device(), candidate_id);
    // A broker can sign any right; an approved join request is endpoint policy, not
    // something that a broker signature can create.
    let mut broker_minted = request.clone();
    broker_minted.committer.statement.right = AdmissionRight::Admit;
    broker_minted.committer.signature = broker
        .sign(
            StatementClass::new(
                "ratatoskr.identity.admission-authorization",
                KeyClass::Broker,
            ),
            &broker_minted.committer.statement,
        )
        .unwrap();
    assert_eq!(
        validate_add_commit(&broker_minted, &policy, Timestamp::from_millis(11)),
        Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::CommitterRight
        })
    );
    // Even naming a real invite holder cannot make a broker signature that device's proof.
    broker_minted.committer.statement.right = AdmissionRight::Invite;
    broker_minted.committer.signature = broker
        .sign(
            StatementClass::new(
                "ratatoskr.identity.admission-authorization",
                KeyClass::Broker,
            ),
            &broker_minted.committer.statement,
        )
        .unwrap();
    assert_eq!(
        validate_add_commit(&broker_minted, &policy, Timestamp::from_millis(11)),
        Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::CommitterRight
        })
    );
    // A genuine device signature still cannot mint an absent local role or approved request.
    broker_minted.committer.statement.right = AdmissionRight::Admit;
    broker_minted.committer = Signed::sign(broker_minted.committer.statement, &first_key).unwrap();
    assert_eq!(
        validate_add_commit(&broker_minted, &policy, Timestamp::from_millis(11)),
        Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::CommitterRight
        })
    );
    for (bad, check, now) in [
        {
            let mut bad = request.clone();
            bad.policy_generation = 0;
            (bad, AdmissionCheck::CommitterRight, 11)
        },
        {
            let mut bad = request.clone();
            bad.key_package_ref = KeyPackageRef([99; 32]);
            (bad, AdmissionCheck::CommitterRight, 11)
        },
        {
            let mut bad = request.clone();
            bad.certificate.signature = Signature::from_bytes(&[0; 64]);
            (bad, AdmissionCheck::CertificateChain, 11)
        },
        {
            let mut bad = request.clone();
            bad.committer.signature = Signature::from_bytes(&[0; 64]);
            (bad, AdmissionCheck::CommitterRight, 11)
        },
        {
            let mut bad = request.clone();
            bad.committer.statement.space = SpaceId::from_bytes([99; 16]);
            bad.committer = Signed::sign(bad.committer.statement, &first_key).unwrap();
            (bad, AdmissionCheck::CommitterRight, 11)
        },
        {
            let mut bad = request.clone();
            bad.certificate.statement.client_class = ClientClass::HostTrusting;
            bad.certificate = Signed::sign(bad.certificate.statement, &first_key).unwrap();
            bad.device_set = set.clone();
            (bad, AdmissionCheck::ClientClass, 11)
        },
        {
            let mut bad = request.clone();
            bad.lock = MembershipLock::Solo(inviter);
            (bad, AdmissionCheck::MembershipCriteria, 11)
        },
        {
            let mut bad = request.clone();
            bad.certificate.statement.key_custody =
                KeyCustody::OperatedBy("Gateway".parse().unwrap());
            bad.certificate = Signed::sign(bad.certificate.statement, &first_key).unwrap();
            bad.device_set = set.clone();
            (bad, AdmissionCheck::MembershipCriteria, 11)
        },
        {
            let mut bad = request.clone();
            bad.kt.host_operator = Some(" acME ".into());
            (bad, AdmissionCheck::KeyTransparency, 11)
        },
        {
            let mut bad = request.clone();
            bad.kt.identity_authority_operator = Some("OTHER".into());
            (bad, AdmissionCheck::KeyTransparency, 11)
        },
        {
            let mut bad = request.clone();
            bad.lock = MembershipLock::BridgedPair {
                parties: [
                    inviter,
                    PrincipalId::from_bytes([98; 16]),
                    PrincipalId::from_bytes([99; 16]),
                ]
                .into_iter()
                .collect(),
            };
            (bad, AdmissionCheck::MembershipCriteria, 11)
        },
        (request.clone(), AdmissionCheck::KeyTransparency, 3_600_012),
        {
            let mut bad = request.clone();
            bad.kt.witness_operators = vec!["same".into(), "same".into()];
            (bad, AdmissionCheck::KeyTransparency, 11)
        },
    ] {
        assert_eq!(
            validate_add_commit(&bad, &policy, Timestamp::from_millis(now)).unwrap_err(),
            IdentityError::AdmissionRejected { check }
        );
    }
    let consented = JoinState::Invited
        .allow(
            request.join_consent.clone().unwrap(),
            Timestamp::from_millis(10),
        )
        .unwrap();
    assert_eq!(
        consented
            .clone()
            .commit(Timestamp::from_millis(7_200_000))
            .unwrap_err(),
        IdentityError::AdmissionRejected {
            check: AdmissionCheck::JoinConsent
        }
    );
    let pending_welcome = consented
        .commit(Timestamp::from_millis(11))
        .unwrap()
        .accept_commit(accepted)
        .unwrap();
    assert_eq!(
        pending_welcome.clone().reject_commit(),
        JoinState::Contradicted
    );
    assert_eq!(
        pending_welcome
            .clone()
            .process_welcome(rtk_proto::ConsentDecision::Deny)
            .unwrap(),
        JoinState::Ended
    );
    assert_eq!(
        pending_welcome
            .process_welcome(rtk_proto::ConsentDecision::Allow)
            .unwrap(),
        JoinState::Joined
    );

    // A signed continuity rotation keeps the recorded certificate valid, but admission and
    // fresh join consent must use the new device key.
    let mut rotated = request.clone();
    let new_key = SigningKey::generate(&mut rng, KeyClass::Device);
    rotated
        .device_set
        .apply_device_key_rotation(
            DeviceKeyRotation::sign(
                principal,
                candidate_id,
                &candidate_key,
                &new_key,
                Timestamp::from_millis(12),
            )
            .unwrap(),
        )
        .unwrap();
    let current_certificate = rotated
        .device_set
        .validate_certificate(
            &rotated.certificate,
            &rotated.certificate_signer,
            Timestamp::from_millis(13),
        )
        .unwrap();
    assert_eq!(current_certificate.device_key, new_key.verifying_key());
    assert_eq!(
        rotated
            .device_set
            .verify_current_device(&rotated.certificate, &new_key.verifying_key())
            .unwrap(),
        current_certificate
    );
    assert_eq!(
        rotated
            .device_set
            .verify_current_device(&rotated.certificate, &candidate_key.verifying_key())
            .unwrap_err(),
        IdentityError::NotAdmitted
    );
    rotated.kt.device_key = new_key.verifying_key();
    assert_eq!(
        validate_add_commit(&rotated, &policy, Timestamp::from_millis(13)).unwrap_err(),
        IdentityError::AdmissionRejected {
            check: AdmissionCheck::JoinConsent
        }
    );
    let renewed_consent = sign_join_consent(consent.statement.clone(), &new_key).unwrap();
    rotated.join_consent = Some(
        VerifiedJoinConsent::verify(
            &renewed_consent,
            &current_certificate,
            space,
            key_package_ref,
            inviter,
            Timestamp::from_millis(13),
        )
        .unwrap(),
    );
    assert_eq!(
        validate_add_commit(&rotated, &policy, Timestamp::from_millis(13))
            .unwrap()
            .device(),
        candidate_id
    );

    let mut forged = request.clone();
    forged.join_consent = None;
    assert!(matches!(
        validate_add_commit(&forged, &policy, Timestamp::from_millis(11)),
        Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::JoinConsent
        })
    ));
    let mut future_head = request.clone();
    future_head.kt.head_at =
        Timestamp::from_millis(11).saturating_add(rtk_types::defaults::CLOCK_LEAD);
    validate_add_commit(&future_head, &policy, Timestamp::from_millis(11)).unwrap();
    future_head.kt.head_at =
        Timestamp::from_millis(12).saturating_add(rtk_types::defaults::CLOCK_LEAD);
    assert!(matches!(
        validate_add_commit(&future_head, &policy, Timestamp::from_millis(11)),
        Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::KeyTransparency
        })
    ));
    let mut mismatched_kt = request;
    mismatched_kt.kt.device = first_id;
    assert!(matches!(
        validate_add_commit(&mismatched_kt, &policy, Timestamp::from_millis(11)),
        Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::KeyTransparency
        })
    ));
    let outsider_consent_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let forged_consent = sign_join_consent(
        JoinConsent {
            space,
            key_package_ref,
            inviter_principal: inviter,
            expiry: Timestamp::from_millis(7_200_000),
            redemption: None,
        },
        &outsider_consent_key,
    )
    .unwrap();
    assert!(
        VerifiedJoinConsent::verify(
            &forged_consent,
            &candidate,
            space,
            key_package_ref,
            inviter,
            Timestamp::from_millis(10),
        )
        .is_err()
    );
}

#[test]
fn device_link_requires_a_set_member_and_nonempty_derived_sas() {
    let mut rng = SeededRng::from_u64(60);
    let (principal, approving_device, _) = ids(210);
    let approving_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let new_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let mut device_set = DeviceSet::from_initial(
        Signed::sign(
            certificate(
                principal,
                approving_device,
                &approving_key,
                Admitter::Device(approving_device),
            ),
            &approving_key,
        )
        .unwrap(),
        &approving_key.verifying_key(),
        None,
    )
    .unwrap();
    let new_device = rtk_types::DeviceId::from_bytes([213; 16]);
    let proposal = Proposal {
        id: rtk_types::ProposalId::from_bytes([214; 16]),
        class: CeremonyClass::DeviceLinking,
        principal,
        decision: Vec::new(),
        created_at: Timestamp::from_millis(1),
        expiry: Timestamp::from_millis(1000),
    };
    let rendered = "Link new device";
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: CeremonyClass::DeviceLinking,
            decision: CeremonyDecision::Confirm,
            rendered: rendered_digest(&proposal, rendered).unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device: approving_device,
            confirmed_at: Timestamp::from_millis(2),
        },
        &approving_key,
    )
    .unwrap();
    let transcript = b"transcript".to_vec();
    let mut sas_input = Vec::new();
    sas_input.extend_from_slice(b"ratatoskr.device-link.sas\0");
    sas_input.extend_from_slice(&approving_key.verifying_key().to_bytes());
    sas_input.extend_from_slice(&new_key.verifying_key().to_bytes());
    sas_input.extend_from_slice(&transcript);
    let digest = rtk_crypto::sha256(&sas_input);
    let sas = digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let request = |presented_sas: String, approving_key: VerifyingKey| DeviceLinkRequest {
        approving_device,
        new_device,
        approving_key,
        new_key: new_key.verifying_key(),
        transcript: transcript.clone(),
        presented_sas,
        proposal: proposal.clone(),
        confirmation: confirmation.clone(),
        rendered: rendered.to_owned(),
        first_separate_device: false,
    };
    assert!(
        validate_device_link(
            &request(String::new(), approving_key.verifying_key()),
            &device_set
        )
        .is_err()
    );
    assert!(
        validate_device_link(
            &request("00000000".into(), approving_key.verifying_key()),
            &device_set
        )
        .is_err()
    );
    let approved = validate_device_link(
        &request(sas.clone(), approving_key.verifying_key()),
        &device_set,
    )
    .unwrap();
    let linked_certificate = certificate(
        principal,
        new_device,
        &new_key,
        Admitter::Device(approving_device),
    );
    let swapped_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let swapped = DeviceCertificate {
        device_key: swapped_key.verifying_key(),
        ..linked_certificate.clone()
    };
    let issued = Signed::sign(swapped, &approving_key).unwrap();
    let evidence = rtk_identity::DeviceProof::direct(&issued, &swapped_key).unwrap();
    assert_eq!(
        device_set
            .clone()
            .admit_certificate_linked(
                issued,
                &approving_key.verifying_key(),
                &approved,
                &evidence,
                Timestamp::from_millis(3)
            )
            .unwrap_err(),
        IdentityError::NotAdmitted
    );
    let issued = Signed::sign(linked_certificate, &approving_key).unwrap();
    let invitation = LinkInvitation {
        principal,
        org: rtk_types::OrgId::from_bytes([5; 16]),
        approving_device,
        approving_key: approving_key.verifying_key(),
        nonce: [1; 32],
        expires: Timestamp::from_millis(2),
    };
    let offer = Signed::sign(
        LinkOffer {
            client_class: ClientClass::Native,
            invitation: invitation.digest().unwrap(),
            device: new_device,
            device_key: new_key.verifying_key(),
            nonce: [2; 32],
        },
        &new_key,
    )
    .unwrap();
    verify_link_offer(&invitation, &offer, Timestamp::from_millis(1)).unwrap();
    assert!(verify_link_offer(&invitation, &offer, Timestamp::from_millis(3)).is_err());
    let mut browser = offer.statement.clone();
    browser.client_class = ClientClass::HostTrusting;
    assert_ne!(
        link_comparison(&invitation, &browser),
        link_comparison(&invitation, &offer.statement)
    );
    let browser = Signed::sign(browser, &new_key).unwrap();
    verify_link_offer(&invitation, &browser, Timestamp::from_millis(1)).unwrap();
    assert!(
        device_set
            .admit_certificate(
                issued.clone(),
                &approving_key.verifying_key(),
                &DeviceProof::link(&invitation, &browser),
                Timestamp::from_millis(3)
            )
            .is_err()
    );
    let evidence = DeviceProof::link(&invitation, &offer);
    let mut other = invitation.clone();
    other.nonce[0] += 1;
    assert!(
        device_set
            .admit_certificate(
                issued.clone(),
                &approving_key.verifying_key(),
                &DeviceProof::link(&other, &offer),
                Timestamp::from_millis(3)
            )
            .is_err()
    );
    // Historical verification uses the original transcript even after the invitation expires.
    device_set
        .admit_certificate_linked(
            issued,
            &approving_key.verifying_key(),
            &approved,
            &evidence,
            Timestamp::from_millis(3),
        )
        .unwrap();
    let outsider = SigningKey::generate(&mut rng, KeyClass::Device);
    assert!(
        validate_device_link(&request(sas.clone(), outsider.verifying_key()), &device_set).is_err()
    );
    // PRD §20.1: a person's other device confirms a link this one proposed, with its own key. A
    // shell counts on the proposing machine only, and nobody outside the set confirms.
    let stranger = rtk_types::DeviceId::from_bytes([216; 16]);
    for (device, key, channel, valid) in [
        (new_device, &new_key, CeremonyChannel::SeparateDevice, true),
        (new_device, &new_key, CeremonyChannel::SharedShell, false),
        (
            approving_device,
            &approving_key,
            CeremonyChannel::SharedShell,
            true,
        ),
        (
            approving_device,
            &new_key,
            CeremonyChannel::SeparateDevice,
            false,
        ),
        (stranger, &outsider, CeremonyChannel::SeparateDevice, false),
    ] {
        let mut confirmed = request(sas.clone(), approving_key.verifying_key());
        confirmed.first_separate_device = true;
        confirmed.confirmation = Signed::sign(
            CeremonyConfirmation {
                device,
                channel: channel.clone(),
                ..confirmation.statement.clone()
            },
            key,
        )
        .unwrap();
        assert_eq!(
            validate_device_link(&confirmed, &device_set).is_ok(),
            valid,
            "{device} {channel:?}"
        );
    }

    let confirmation_for = |proposal: &Proposal, class: CeremonyClass, confirmed_at: u64| {
        Signed::sign(
            CeremonyConfirmation {
                proposal: proposal.id,
                class,
                decision: CeremonyDecision::Confirm,
                rendered: rendered_digest(proposal, rendered).unwrap(),
                channel: CeremonyChannel::SeparateDevice,
                device: approving_device,
                confirmed_at: Timestamp::from_millis(confirmed_at),
            },
            &approving_key,
        )
        .unwrap()
    };
    for (proposal, class, confirmed_at) in [
        (proposal.clone(), CeremonyClass::DeviceLinking, 1000),
        (proposal.clone(), CeremonyClass::DeviceLinking, 0),
        (
            Proposal {
                principal: PrincipalId::from_bytes([215; 16]),
                ..proposal.clone()
            },
            CeremonyClass::DeviceLinking,
            2,
        ),
        (
            Proposal {
                class: CeremonyClass::HumanApproval,
                ..proposal.clone()
            },
            CeremonyClass::DeviceLinking,
            2,
        ),
    ] {
        let mut altered = request(String::new(), approving_key.verifying_key());
        altered.proposal = proposal.clone();
        altered.confirmation = confirmation_for(&proposal, class, confirmed_at);
        altered.presented_sas = sas.clone();
        assert!(validate_device_link(&altered, &device_set).is_err());
    }
}

#[test]
fn one_key_controller_changes_use_sequencing_time_and_never_trust_signed_time() {
    let mut rng = SeededRng::from_u64(3);
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let replacement = SigningKey::generate(&mut rng, KeyClass::Controller);
    let set = rtk_proto::ControllerSet::new(
        1,
        vec![KeyMaterial::Ed25519(controller.verifying_key())],
        1,
        1,
    )
    .unwrap();
    let principal = PrincipalId::from_bytes([50; 16]);
    let device_id = rtk_types::DeviceId::from_bytes([51; 16]);
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let device_set = DeviceSet::from_initial(
        Signed::sign(
            certificate(
                principal,
                device_id,
                &device_key,
                Admitter::Device(device_id),
            ),
            &device_key,
        )
        .unwrap(),
        &device_key.verifying_key(),
        None,
    )
    .unwrap();
    let statement = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::ControllerChange {
                base_version: 1,
                change: ControllerSetChange::ReplaceKey {
                    old: KeyMaterial::Ed25519(controller.verifying_key())
                        .id()
                        .unwrap(),
                    new: KeyMaterial::Ed25519(replacement.verifying_key()),
                },
                proposed_at: Timestamp::UNIX_EPOCH,
            },
            signed_at: Timestamp::UNIX_EPOCH,
        },
        &[&controller],
    )
    .unwrap();
    let pending = evaluate_controller_change(
        &set,
        &statement,
        principal,
        Timestamp::from_millis(1),
        Timestamp::from_millis(1),
        DurationMs::from_hours(72),
        &[],
        None,
        &[],
        &[],
        &device_set,
        &[],
        &[],
        Timestamp::from_millis(1),
        DurationMs::from_hours(1),
        None,
    )
    .unwrap();
    assert!(matches!(pending, ControllerEvaluation::Pending(_)));
    let stranger = SigningKey::generate(&mut rng, KeyClass::Device);
    let stranger_veto = Signed::sign(
        DeviceControllerVeto {
            signer: stranger.verifying_key(),
            principal,
            change: statement.digest().unwrap(),
        },
        &stranger,
    )
    .unwrap();
    let still_pending = evaluate_controller_change(
        &set,
        &statement,
        principal,
        Timestamp::from_millis(2),
        Timestamp::from_millis(1),
        DurationMs::from_hours(72),
        &[],
        None,
        &[(stranger_veto.clone(), Timestamp::from_millis(2).into())],
        &[],
        &device_set,
        &[],
        &[],
        Timestamp::from_millis(1),
        DurationMs::from_hours(1),
        None,
    )
    .unwrap();
    assert!(matches!(still_pending, ControllerEvaluation::Pending(_)));
    let applied = evaluate_controller_change(
        &set,
        &statement,
        principal,
        Timestamp::from_millis(72 * 3_600_000 + 2),
        Timestamp::from_millis(1),
        DurationMs::from_hours(72),
        &[],
        None,
        &[],
        &[],
        &device_set,
        &[match pending.clone() {
            ControllerEvaluation::Pending(pending) => pending,
            _ => unreachable!("the proposal is pending before its window"),
        }],
        &[],
        Timestamp::from_millis(1),
        DurationMs::from_hours(1),
        None,
    )
    .unwrap();
    assert!(matches!(applied, ControllerEvaluation::Applied(_)));
    let history = vec![
        ControllerSetHistory {
            sequenced_at: Timestamp::from_millis(1),
            set: set.clone(),
            point: Timestamp::from_millis(1).into(),
        },
        ControllerSetHistory {
            sequenced_at: Timestamp::from_millis(2),
            point: Timestamp::from_millis(2).into(),
            set: match applied {
                ControllerEvaluation::Applied(ref changed) => changed.clone(),
                _ => unreachable!(),
            },
        },
    ];
    assert_eq!(
        revert_suspect_range(&history, Timestamp::from_millis(2)),
        Some(set)
    );
}

#[test]
fn allowed_external_controller_material_can_join_a_controller_set() {
    let mut rng = SeededRng::from_u64(56);
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let set = ControllerSet::new(
        1,
        vec![KeyMaterial::Ed25519(controller.verifying_key())],
        1,
        1,
    )
    .unwrap();
    let passkey = KeyMaterial::Passkey {
        credential_id: vec![1; 16],
        cose_key: vec![2; 32],
    };
    for key in [
        passkey,
        KeyMaterial::OpenPgp {
            fingerprint: vec![3; 20],
            primary: vec![3; 20],
        },
    ] {
        let changed =
            apply_controller_change(&set, &ControllerSetChange::AddKey(key.clone()), &[]).unwrap();
        assert!(changed.keys().contains(&key));
    }
}

#[test]
fn pending_controller_keys_cannot_sign_high_risk_statements() {
    let mut rng = SeededRng::from_u64(58);
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let principal = PrincipalId::from_bytes([173; 16]);
    let set = ControllerSet::new(
        1,
        vec![KeyMaterial::Ed25519(controller.verifying_key())],
        1,
        1,
    )
    .unwrap();
    let statement = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::Reveal {
                secret: SecretHandleId::from_bytes([174; 16]),
            },
            signed_at: Timestamp::from_millis(1),
        },
        &[&controller],
    )
    .unwrap();
    let pending = PendingChange {
        principal,
        digest: [175; 32],
        base_version: 1,
        proposed_at: Timestamp::from_millis(1),
        window_ends: Timestamp::from_millis(1000),
        signers: vec![
            KeyMaterial::Ed25519(controller.verifying_key())
                .id()
                .unwrap(),
        ],
    };
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let device = rtk_types::DeviceId::from_bytes([171; 16]);
    let device_set = DeviceSet::from_initial(
        Signed::sign(
            certificate(principal, device, &device_key, Admitter::Device(device)),
            &device_key,
        )
        .unwrap(),
        &device_key.verifying_key(),
        None,
    )
    .unwrap();
    assert_eq!(
        evaluate_high_risk_statement(
            &set,
            &statement,
            principal,
            Timestamp::from_millis(2),
            Timestamp::from_millis(2),
            DurationMs::from_hours(72),
            &[],
            None,
            &[],
            &[],
            &device_set,
            &[pending],
            &[],
            Timestamp::from_millis(2),
            DurationMs::from_hours(1),
            None,
        )
        .unwrap_err(),
        IdentityError::PolicyDenied
    );
}

#[test]
fn mutual_controller_vetoes_deadlock_but_unsigned_vetoes_do_not() {
    let mut rng = SeededRng::from_u64(59);
    let c1 = SigningKey::generate(&mut rng, KeyClass::Controller);
    let c2 = SigningKey::generate(&mut rng, KeyClass::Controller);
    let replacement = SigningKey::generate(&mut rng, KeyClass::Controller);
    let principal = PrincipalId::from_bytes([180; 16]);
    let set = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(c1.verifying_key()),
            KeyMaterial::Ed25519(c2.verifying_key()),
        ],
        1,
        2,
    )
    .unwrap();
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let device_id = rtk_types::DeviceId::from_bytes([181; 16]);
    let device_set = DeviceSet::from_initial(
        Signed::sign(
            certificate(
                principal,
                device_id,
                &device_key,
                Admitter::Device(device_id),
            ),
            &device_key,
        )
        .unwrap(),
        &device_key.verifying_key(),
        None,
    )
    .unwrap();
    let statement = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::ControllerChange {
                base_version: 1,
                change: ControllerSetChange::ReplaceKey {
                    old: KeyMaterial::Ed25519(c1.verifying_key()).id().unwrap(),
                    new: KeyMaterial::Ed25519(replacement.verifying_key()),
                },
                proposed_at: Timestamp::from_millis(1),
            },
            signed_at: Timestamp::from_millis(1),
        },
        &[&c1],
    )
    .unwrap();
    let current_digest = statement.digest().unwrap();
    let other = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::ControllerChange {
                base_version: 1,
                change: ControllerSetChange::RemoveKey(
                    KeyMaterial::Ed25519(c1.verifying_key()).id().unwrap(),
                ),
                proposed_at: Timestamp::from_millis(2),
            },
            signed_at: Timestamp::from_millis(2),
        },
        &[&c2],
    )
    .unwrap();
    let other_digest = other.digest().unwrap();
    let valid_veto = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::Veto {
                change: current_digest,
            },
            signed_at: Timestamp::from_millis(2),
        },
        &[&c2],
    )
    .unwrap();
    let unsigned_competing = SignedControllerStatement {
        statement: ControllerStatement {
            principal,
            body: ControllerStatementBody::Veto {
                change: other_digest,
            },
            signed_at: Timestamp::from_millis(2),
        },
        signatures: Vec::new(),
    };
    let result = evaluate_controller_change(
        &set,
        &statement,
        principal,
        Timestamp::from_millis(3),
        Timestamp::from_millis(1),
        DurationMs::from_hours(72),
        &[
            (valid_veto.clone(), Timestamp::from_millis(3).into()),
            (unsigned_competing, Timestamp::from_millis(3).into()),
        ],
        None,
        &[],
        &[],
        &device_set,
        &[PendingChange {
            principal,
            digest: other_digest,
            base_version: 1,
            proposed_at: Timestamp::from_millis(2),
            window_ends: Timestamp::from_millis(1000),
            signers: vec![KeyMaterial::Ed25519(c2.verifying_key()).id().unwrap()],
        }],
        &[],
        Timestamp::from_millis(1),
        DurationMs::from_hours(1),
        None,
    )
    .unwrap();
    assert_eq!(result, ControllerEvaluation::Vetoed);
    let competing_veto = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::Veto {
                change: other_digest,
            },
            signed_at: Timestamp::from_millis(3),
        },
        &[&c1],
    )
    .unwrap();
    for (current, competing, signer) in [(&statement, &other, &c2), (&other, &statement, &c1)] {
        let result = evaluate_controller_change(
            &set,
            current,
            principal,
            Timestamp::from_millis(4),
            Timestamp::from_millis(2),
            DurationMs::from_hours(72),
            &[
                (valid_veto.clone(), Timestamp::from_millis(3).into()),
                (competing_veto.clone(), Timestamp::from_millis(3).into()),
            ],
            None,
            &[],
            &[],
            &device_set,
            &[PendingChange {
                principal,
                digest: competing.digest().unwrap(),
                base_version: 1,
                proposed_at: Timestamp::from_millis(2),
                window_ends: Timestamp::from_millis(2 + 72 * 3_600_000),
                signers: vec![KeyMaterial::Ed25519(signer.verifying_key()).id().unwrap()],
            }],
            &[],
            Timestamp::from_millis(2),
            DurationMs::from_hours(1),
            None,
        )
        .unwrap();
        assert_eq!(result, ControllerEvaluation::Deadlocked);
    }
}

/// An org's root and three signers, two of whom must agree.
struct Org {
    id: rtk_types::OrgId,
    root: SigningKey,
    signers: Vec<SigningKey>,
}

impl Org {
    fn new(seed: u64) -> (Self, SeededRng) {
        let mut rng = SeededRng::from_u64(seed);
        let root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
        let signers = (0..3)
            .map(|_| SigningKey::generate(&mut rng, KeyClass::IdentityAuthority))
            .collect();
        let id = rtk_types::OrgId::from_bytes([70; 16]);
        (Self { id, root, signers }, rng)
    }
    fn set(&self) -> OrgSigners {
        OrgSigners::new(
            self.signers.iter().map(SigningKey::verifying_key).collect(),
            2,
        )
        .unwrap()
    }
    fn pinned(&self) -> OrgRoot {
        OrgRoot::new(self.id, self.root.verifying_key())
            .pinned(4, Some(self.set()))
            .unwrap()
    }
    fn rotation(
        &self,
        new_root: &SigningKey,
        authorities: Vec<IdentityAuthorityKeyCertificate>,
        signers: &[&SigningKey],
    ) -> SignedOrgRootRotation {
        let mut signed = SignedOrgRootRotation::sign(
            OrgRootRotation {
                org: self.id,
                old_root: self.root.verifying_key(),
                new_root: new_root.verifying_key(),
                generation: 5,
                issued_at: Timestamp::from_millis(10),
                agreed_by: self.set(),
                signers: self.set(),
                authorities,
            },
            &self.root,
            new_root,
        )
        .unwrap();
        for signer in signers {
            signed.add_signer(signer).unwrap();
        }
        signed
    }
}

#[test]
fn a_root_rotates_with_the_old_root_and_the_threshold_of_pinned_signers() {
    let (org, mut rng) = Org::new(4);
    let new_root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let online = |issued, expiry, root: &SigningKey| {
        IdentityAuthorityKeyCertificate::sign(
            org.id,
            org.signers[0].verifying_key(),
            Timestamp::from_millis(issued),
            Timestamp::from_millis(expiry),
            root,
        )
        .unwrap()
    };
    let recertified = online(10, 1000, &new_root);
    let statement = OrgRootStatement::Rotation {
        rotation: org.rotation(
            &new_root,
            vec![recertified.clone()],
            &[&org.signers[0], &org.signers[2]],
        ),
    };
    // Nobody can pass the rotation on without the org's online keys: they are part of what the
    // root and its signers signed (§18.6).
    let mut stripped = statement.clone();
    let OrgRootStatement::Rotation { rotation } = &mut stripped else {
        unreachable!()
    };
    rotation.rotation.authorities.clear();
    let mut root = org.pinned();
    assert_eq!(
        root.apply(&stripped, Timestamp::from_millis(11)),
        Err(IdentityError::SignatureInvalid)
    );
    assert_eq!(root, org.pinned());
    assert!(root.apply(&statement, Timestamp::from_millis(11)).unwrap());
    assert_eq!(
        (root.key(), root.generation()),
        (new_root.verifying_key(), 5)
    );
    assert_eq!(root.authority(&recertified.key), Some(&recertified));
    // Whoever pins the new root by hand still knows the rotation that ended in it.
    let anew = OrgRoot::new(org.id, new_root.verifying_key())
        .pinned(5, Some(org.set()))
        .unwrap();
    assert!(anew.ends_here(&statement));
    // Without the old root's word or the signers' it proves nothing to them either.
    let altered = |change: fn(&mut SignedOrgRootRotation)| {
        let mut statement = statement.clone();
        let OrgRootStatement::Rotation { rotation } = &mut statement else {
            unreachable!()
        };
        change(rotation);
        statement
    };
    assert!(!anew.ends_here(&altered(|rotation| {
        rotation.signer_signatures.pop();
    })));
    assert!(!anew.ends_here(&altered(|rotation| {
        rotation.old_root_signature = rotation.new_root_signature;
    })));
    assert!(!anew.ends_here(&stripped));
    assert!(!org.pinned().ends_here(&statement));
    // Under the old root the same key certifies nothing any more.
    assert_eq!(
        online(1, 1000, &org.root).verify(&root, Timestamp::from_millis(12)),
        Err(IdentityError::SignatureInvalid)
    );
    // A device the org enrolled before the rotation still begins its set, at its own time.
    let (agent, device, _) = ids(90);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let enrolled = Signed::sign(
        certificate(agent, device, &key, Admitter::OrgEnrollment(org.id)),
        &org.signers[0],
    )
    .unwrap();
    let old = IdentityAuthorityKeyCertificate::sign(
        org.id,
        org.signers[0].verifying_key(),
        Timestamp::from_millis(10),
        Timestamp::from_millis(1000),
        &org.root,
    )
    .unwrap();
    let set = |root: &OrgRoot| {
        DeviceSet::from_initial_org(
            enrolled.clone(),
            root.certified(&old),
            root,
            Timestamp::from_millis(10),
            PrincipalKind::Agent,
            None,
        )
    };
    set(&org.pinned()).unwrap();
    set(&root).unwrap();
    for since in [9, 10, 11] {
        let declaration = OrgRootStatement::Compromise(
            Signed::sign(
                RootCompromiseStatement {
                    org: org.id,
                    root: org.root.verifying_key(),
                    compromised_since: Timestamp::from_millis(since),
                },
                &org.root,
            )
            .unwrap(),
        );
        let now = Timestamp::from_millis(12);
        let mut returning = org.pinned();
        returning.apply(&declaration, now).unwrap();
        assert_eq!(returning.apply(&statement, now).is_ok(), since > 10);
        assert_eq!(returning.is_compromised(), since <= 10);
        let mut current = org.pinned();
        current.apply(&statement, now).unwrap();
        assert!(current.apply(&declaration, now).is_err());
        assert_eq!(current, root);
    }
    // Relayed again it changes nothing.
    assert!(!root.apply(&statement, Timestamp::from_millis(12)).unwrap());
    // A client that was offline until the new certificate lapsed still follows the root.
    let mut late = org.pinned();
    assert!(
        late.apply(&statement, Timestamp::from_millis(2000))
            .unwrap()
    );
    assert_eq!(late.key(), new_root.verifying_key());
    assert_eq!(
        recertified.verify(&late, Timestamp::from_millis(2000)),
        Err(IdentityError::NotAdmitted)
    );

    let compromise = OrgRootStatement::Compromise(
        Signed::sign(
            RootCompromiseStatement {
                org: org.id,
                root: new_root.verifying_key(),
                compromised_since: Timestamp::from_millis(20),
            },
            &new_root,
        )
        .unwrap(),
    );
    assert!(root.apply(&compromise, Timestamp::from_millis(21)).unwrap());
    assert!(root.is_compromised());
    assert_eq!(root.compromised_since(), Some(Timestamp::from_millis(20)));
    assert!(!root.statement_is_suspect(Timestamp::from_millis(19)));
    assert!(root.statement_is_suspect(Timestamp::from_millis(20)));
}

#[test]
fn a_stolen_root_alone_cannot_rotate_itself() {
    let (org, mut rng) = Org::new(57);
    let thief = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let now = Timestamp::from_millis(11);
    let own: Vec<_> = (0..3)
        .map(|_| SigningKey::generate(&mut rng, KeyClass::IdentityAuthority))
        .collect();
    let refused = |mut root: OrgRoot, rotation: SignedOrgRootRotation| {
        let before = root.clone();
        assert!(root.apply_rotation(&rotation, now).is_err());
        assert_eq!(root, before);
    };
    // Signers the thief certified under the stolen root are nobody's signers.
    let mut root = org.pinned();
    for key in &own {
        root.pin_identity_authority(
            IdentityAuthorityKeyCertificate::sign(
                org.id,
                key.verifying_key(),
                Timestamp::from_millis(1),
                Timestamp::from_millis(1000),
                &org.root,
            )
            .unwrap(),
            now,
        )
        .unwrap();
    }
    refused(
        root,
        org.rotation(&thief, Vec::new(), &own.iter().collect::<Vec<_>>()),
    );
    // One signer is below the threshold, and signs once however often it is listed.
    let mut once = org.rotation(&thief, Vec::new(), &[&org.signers[1]]);
    let repeated = once.signer_signatures[0];
    once.signer_signatures.push(repeated);
    refused(org.pinned(), once);
    // The old root's signature on something else, and a root pinned without signers.
    let agreed: Vec<_> = org.signers.iter().collect();
    let mut other = org.rotation(&thief, Vec::new(), &agreed);
    let another = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    other.old_root_signature = org.rotation(&another, Vec::new(), &[]).old_root_signature;
    refused(org.pinned(), other);
    refused(
        OrgRoot::new(org.id, org.root.verifying_key())
            .pinned(4, None)
            .unwrap(),
        org.rotation(&thief, Vec::new(), &agreed),
    );
    // What the signers agreed to cannot be altered afterwards.
    let mut altered = org.rotation(&thief, Vec::new(), &agreed);
    altered.rotation.signers = OrgSigners::new(vec![own[0].verifying_key()], 1).unwrap();
    refused(org.pinned(), altered);
    // The root is no signer of its own rotation.
    let own = OrgSigners::new(vec![org.root.verifying_key()], 1).unwrap();
    let pinned = OrgRoot::new(org.id, org.root.verifying_key()).pinned(4, Some(own));
    assert_eq!(pinned, Err(IdentityError::PolicyDenied));
}

#[test]
fn org_enrollment_is_pinned_and_refused_for_human_principals() {
    let mut rng = SeededRng::from_u64(11);
    let org = rtk_types::OrgId::from_bytes([140; 16]);
    let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let authority_key = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let authority = IdentityAuthorityKeyCertificate::sign(
        org,
        authority_key.verifying_key(),
        Timestamp::from_millis(1),
        Timestamp::from_millis(1000),
        &root_key,
    )
    .unwrap();
    let root = OrgRoot::new(org, root_key.verifying_key());
    let principal = PrincipalId::from_bytes([141; 16]);
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let cert = certificate(
        principal,
        rtk_types::DeviceId::from_bytes([142; 16]),
        &device_key,
        Admitter::OrgEnrollment(org),
    );
    let signed = Signed::sign(cert, &authority_key).unwrap();
    let mut set = DeviceSet::from_initial_org(
        signed.clone(),
        &authority,
        &root,
        Timestamp::from_millis(2),
        PrincipalKind::Agent,
        None,
    )
    .unwrap();
    let evidence = rtk_identity::DeviceProof::direct(&signed, &device_key).unwrap();
    assert!(
        set.admit_certificate(
            signed.clone(),
            &authority_key.verifying_key(),
            &evidence,
            Timestamp::from_millis(2)
        )
        .is_err()
    );
    assert!(
        DeviceSet::from_initial_org(
            signed,
            &authority,
            &root,
            Timestamp::from_millis(2),
            PrincipalKind::Human,
            None,
        )
        .is_err()
    );
    let later_device = rtk_types::DeviceId::from_bytes([143; 16]);
    let later_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let later_certificate = certificate(
        principal,
        later_device,
        &later_key,
        Admitter::OrgEnrollment(org),
    );
    let later_signed = Signed::sign(later_certificate, &authority_key).unwrap();
    let evidence = rtk_identity::DeviceProof::direct(&later_signed, &later_key).unwrap();
    assert_eq!(
        set.admit_certificate(
            later_signed,
            &authority_key.verifying_key(),
            &evidence,
            Timestamp::from_millis(1000)
        )
        .unwrap_err(),
        IdentityError::NotAdmitted
    );
    let credential = PrincipalCredential {
        agent_of: None,
        may_add_agents: false,
        recovery_receipts: Vec::new(),
        external_roles: Vec::new(),
        enrollment_passkey: None,
        reissued: false,
        home_nonce: None,
        principal_id: principal,
        kind: PrincipalKind::Human,
        org,
        handle: None,
        controller_set: None,
        objection_windows: Default::default(),
        issued_at: Timestamp::from_millis(1),
        expiry: Timestamp::from_millis(1000),
    };
    let signed_credential = Signed::sign(credential, &authority_key).unwrap();
    assert_eq!(
        Principal::from_verified(
            &signed_credential,
            &authority,
            &root,
            Timestamp::from_millis(2),
            set,
        )
        .unwrap_err(),
        IdentityError::PolicyDenied
    );
}

#[test]
fn recovery_codes_are_enrolled_single_use_and_rotate() {
    let mut rng = SeededRng::from_u64(5);
    let code = RecoveryCode::generate(&mut rng);
    let mut store = RecoveryCodeStore::default();
    assert_eq!(store.enroll(&code).generation, 0);
    let wrong = RecoveryCode::generate(&mut rng);
    assert!(store.consume(&wrong, &mut rng).is_err());
    let (signer, next) = store.consume(&code, &mut rng).unwrap();
    assert_eq!(signer.generation, 1);
    assert_ne!(signer.id, code.signer_id());
    assert!(store.consume(&code, &mut rng).is_err());
    let (next_signer, _next_next) = store.consume(&next, &mut rng).unwrap();
    assert_eq!(next_signer.generation, 2);
}

#[test]
fn recovery_code_signs_admission_and_removal_statements() {
    let mut rng = SeededRng::from_u64(55);
    let (principal, first_device, _) = ids(200);
    let first_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let recovery_code = RecoveryCode::generate(&mut rng);
    let mut set = DeviceSet::from_initial(
        Signed::sign(
            certificate(
                principal,
                first_device,
                &first_key,
                Admitter::Device(first_device),
            ),
            &first_key,
        )
        .unwrap(),
        &first_key.verifying_key(),
        Some(recovery_code.verifying_key()),
    )
    .unwrap();
    let recovered_device = rtk_types::DeviceId::from_bytes([202; 16]);
    let recovered_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let recovered_certificate = certificate(
        principal,
        recovered_device,
        &recovered_key,
        Admitter::RecoverySigner(principal),
    );
    let recovered_signed = Signed {
        signature: recovery_code.sign(&recovered_certificate).unwrap(),
        statement: recovered_certificate,
    };
    let evidence = rtk_identity::DeviceProof::direct(&recovered_signed, &recovered_key).unwrap();
    set.admit_certificate(
        recovered_signed,
        &recovery_code.verifying_key(),
        &evidence,
        Timestamp::from_millis(10),
    )
    .unwrap();
    let removal = DeviceSetRecoveryRemoval {
        role: None,
        principal,
        device: recovered_device,
        removed_at: Timestamp::from_millis(11),
    };
    let signed_removal = Signed {
        signature: recovery_code.sign(&removal).unwrap(),
        statement: removal,
    };
    set.remove_by_recovery(signed_removal, &recovery_code.verifying_key())
        .unwrap();
    assert!(!set.device(recovered_device).unwrap().is_active());
}

#[test]
fn safe_rejoin_distinguishes_restored_from_broker_regression() {
    assert_eq!(
        safe_rejoin_decision(SafeRejoinInput {
            local_generation: 10,
            broker_generation: 5,
            hardware_counter: Some(10),
            checkpoint_generation: None,
            local_epoch: 1,
            broker_epoch: 1,
            queued_handshakes: 0,
            key_status: KeyAdmissionStatus::Active,
        })
        .unwrap(),
        SafeRejoinDecision::BrokerRegressed
    );
    assert_eq!(
        safe_rejoin_decision(SafeRejoinInput {
            local_generation: 5,
            broker_generation: 10,
            hardware_counter: Some(11),
            checkpoint_generation: None,
            local_epoch: 1,
            broker_epoch: 1,
            queued_handshakes: 0,
            key_status: KeyAdmissionStatus::Revoked,
        })
        .unwrap(),
        SafeRejoinDecision::ReadmissionRequired
    );
    assert_eq!(
        safe_rejoin_decision(SafeRejoinInput {
            local_generation: 10,
            broker_generation: 5,
            hardware_counter: None,
            checkpoint_generation: Some(8),
            local_epoch: 1,
            broker_epoch: 9,
            queued_handshakes: 0,
            key_status: KeyAdmissionStatus::Active,
        })
        .unwrap(),
        SafeRejoinDecision::Restored
    );
}

#[test]
fn handles_are_bounded_org_pinned_and_never_reused() {
    let mut rng = SeededRng::from_u64(6);
    let org = rtk_types::OrgId::from_bytes([80; 16]);
    let root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let namespace_binding = Signed::sign(
        OrgNamespace {
            org,
            domain: "org.example".into(),
            root_generation: 0,
        },
        &root,
    )
    .unwrap();
    let mut root = OrgRoot::new(org, root.verifying_key());
    root.pin_namespace(&namespace_binding).unwrap();
    let mut namespace = HandleNamespace::new("org.example", &root).unwrap();
    let principal = PrincipalId::from_bytes([40; 16]);
    namespace.issue("ALICE@org.example", principal).unwrap();
    assert!(normalize_handle(&format!("{}@org.example", "a".repeat(257))).is_err());
    assert!(normalize_handle("a@b@org.example").is_err());
    namespace.retire("alice@org.example").unwrap();
    assert_eq!(
        namespace.resolve("alice@org.example", Timestamp::from_millis(1)),
        HandleResolution::Retired { forward: None }
    );
    assert!(
        namespace
            .issue("alice@org.example", PrincipalId::from_bytes([41; 16]))
            .is_err()
    );
    assert_eq!(
        namespace.retire("missing@org.example").unwrap_err(),
        IdentityError::NotAdmitted
    );
    namespace.issue("bob@org.example", principal).unwrap();
    namespace.reserve("reserved@org.example").unwrap();
    assert_eq!(
        namespace.resolve("reserved@org.example", Timestamp::from_millis(1)),
        HandleResolution::NotFound
    );
    let renamed = namespace
        .rename(
            "bob@org.example",
            "bob2@org.example",
            principal,
            RenameInitiator::PrincipalController,
        )
        .unwrap();
    assert_eq!(renamed.principal, principal);
    namespace
        .publish_forward(
            "bob@org.example",
            principal,
            Timestamp::from_millis(1),
            DurationMs::from_days(1),
        )
        .unwrap();
    assert!(matches!(
        namespace.resolve("bob@org.example", Timestamp::from_millis(2)),
        HandleResolution::Retired { forward: Some(_) }
    ));
}

#[test]
fn workspace_resolution_is_pure_and_role_matrix_refuses_wrong_roles() {
    let cwd = std::path::Path::new("/tmp/project/src");
    let paths = vec![std::path::PathBuf::from("/tmp/project/.ratatoskr/identity")];
    assert_eq!(resolve_identity_path(cwd, &paths), Some(paths[0].clone()));
    assert!(!role_allowed(
        MaterialKind::Passkey,
        KeyRole::IdentityAttestation
    ));
    assert!(role_allowed(
        MaterialKind::OpaqueRecord,
        KeyRole::WebSessionSignIn
    ));
    assert!(!role_allowed(
        MaterialKind::OpaqueRecord,
        KeyRole::BrokerLogin
    ));
    assert!(!role_allowed(MaterialKind::HardwareModule, KeyRole::Wrap));
    let identity = WorkspaceIdentity {
        device: rtk_types::DeviceId::from_bytes([150; 16]),
        machine_binding: [1; 32],
        state_counter: 10,
        secret_handles: Vec::new(),
    };
    assert!(identity.load([1; 32], 5).unwrap().restored);
}

#[test]
fn default_org_controller_set_rejects_duplicate_and_wrong_cc1_slot() {
    let mut rng = SeededRng::from_u64(61);
    let keys = [
        ControllerKeyInfo {
            key: KeyMaterial::Ed25519(
                SigningKey::generate(&mut rng, KeyClass::Controller).verifying_key(),
            ),
            separation: rtk_types::ControllerSeparation::Cc2,
            on_agent_host: false,
        },
        ControllerKeyInfo {
            key: KeyMaterial::Ed25519(
                SigningKey::generate(&mut rng, KeyClass::Controller).verifying_key(),
            ),
            separation: rtk_types::ControllerSeparation::Cc2,
            on_agent_host: false,
        },
        ControllerKeyInfo {
            key: KeyMaterial::Ed25519(
                SigningKey::generate(&mut rng, KeyClass::Controller).verifying_key(),
            ),
            separation: rtk_types::ControllerSeparation::Cc2,
            on_agent_host: false,
        },
    ];
    assert_eq!(
        default_org_managed_set(keys.clone()).unwrap_err(),
        IdentityError::SeparationRequired
    );
    let duplicate = [keys[0].clone(), keys[0].clone(), keys[2].clone()];
    assert_eq!(
        default_org_managed_set(duplicate).unwrap_err(),
        IdentityError::DeviceSetConflict
    );
}

#[test]
fn controller_template_floor_rejects_cc3_and_agent_host_keys() {
    let mut rng = SeededRng::from_u64(63);
    let verifying_key = SigningKey::generate(&mut rng, KeyClass::Controller).verifying_key();
    let key = |separation, on_agent_host| ControllerKeyInfo {
        key: KeyMaterial::Ed25519(verifying_key),
        separation,
        on_agent_host,
    };
    assert_eq!(
        check_template_floor(
            &[
                key(rtk_types::ControllerSeparation::Cc3, false),
                key(rtk_types::ControllerSeparation::Cc3, false)
            ],
            1,
        )
        .unwrap_err(),
        IdentityError::SeparationRequired
    );
    assert_eq!(
        check_template_floor(
            &[
                key(rtk_types::ControllerSeparation::Cc1, true),
                key(rtk_types::ControllerSeparation::Cc1, false)
            ],
            1,
        )
        .unwrap_err(),
        IdentityError::PolicyDenied
    );
}

#[test]
fn pairing_is_the_exact_build_gate() {
    assert_eq!(
        pairing().unwrap_err().outcome(),
        rtk_types::Outcome::CapabilityAbsent
    );
}

#[test]
fn ticket_pop_is_verified_and_single_use() {
    let mut rng = SeededRng::from_u64(7);
    let (principal, device, _) = ids(90);
    let (mut ticket, token) = EnrollmentTicket::issue_default(
        TicketIssuer::Principal(principal),
        rtk_types::OrgId::from_bytes([91; 16]),
        Some(principal),
        EnrollmentMode::AgentTicket,
        Timestamp::from_millis(100),
        &mut rng,
    )
    .unwrap();
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let proof = EnrollmentProof::sign(&ticket, &token, device, &device_key).unwrap();
    assert!(
        ticket
            .redeem(&token, &proof, Timestamp::from_millis(101))
            .is_ok()
    );
    assert!(
        ticket
            .redeem(&token, &proof, Timestamp::from_millis(102))
            .is_err()
    );
    let (mut expired_ticket, expired_token) = EnrollmentTicket::issue_default(
        TicketIssuer::Principal(principal),
        rtk_types::OrgId::from_bytes([92; 16]),
        Some(principal),
        EnrollmentMode::AgentTicket,
        Timestamp::from_millis(100),
        &mut rng,
    )
    .unwrap();
    let expired_proof =
        EnrollmentProof::sign(&expired_ticket, &expired_token, device, &device_key).unwrap();
    assert!(matches!(
        expired_ticket.redeem(
            &expired_token,
            &expired_proof,
            Timestamp::from_millis(100 + 24 * 3_600_000),
        ),
        Err(IdentityError::TicketNotUsable)
    ));
    let (mut bad_ticket, bad_token) = EnrollmentTicket::issue_default(
        TicketIssuer::Principal(principal),
        rtk_types::OrgId::from_bytes([93; 16]),
        Some(principal),
        EnrollmentMode::AgentTicket,
        Timestamp::from_millis(100),
        &mut rng,
    )
    .unwrap();
    let mut bad_proof =
        EnrollmentProof::sign(&bad_ticket, &bad_token, device, &device_key).unwrap();
    bad_proof.signature = Signature::from_bytes(&[0; 64]);
    assert!(matches!(
        bad_ticket.redeem(&bad_token, &bad_proof, Timestamp::from_millis(101)),
        Err(IdentityError::SignatureInvalid)
    ));
}

/// A presentation of `ticket` by a native first device with its own key, two controller keys
/// and, for a human, a recovery signer.
fn presentation(
    ticket: &EnrollmentTicket,
    device: rtk_types::DeviceId,
    key: &SigningKey,
    rng: &mut SeededRng,
    recovery: bool,
) -> TicketPresentation {
    let principal = ticket.principal.unwrap();
    let mut controller =
        || KeyMaterial::Ed25519(SigningKey::generate(rng, KeyClass::Controller).verifying_key());
    let controllers = ControllerSet::new(1, vec![controller(), controller()], 1, 2).unwrap();
    TicketPresentation {
        certificate: Signed::sign(
            DeviceCertificate {
                issued_at: Timestamp::from_millis(101),
                ..certificate(principal, device, key, Admitter::Device(device))
            },
            key,
        )
        .unwrap(),
        controllers,
        recovery: recovery.then(|| RecoverySignerBinding {
            key: RecoveryCode::from_bytes(&[7; 16]).unwrap().verifying_key(),
            bound_at: Timestamp::from_millis(101),
            signature: Signature::from_bytes(&[0; 64]),
        }),
        proof: EnrollmentProof::sign_ticket(ticket.id, device, key).unwrap(),
        ceremony: None,
        authentication: None,
    }
}

/// A stand-in for the adopted WebAuthn verifier: an assertion verifies when its signature is
/// the digest of the challenge under the credential's key.
struct TestWebAuthn;

impl WebAuthnVerifier for TestWebAuthn {
    fn verify(
        &self,
        _credential_id: &[u8],
        cose_key: &[u8],
        challenge: [u8; 32],
        _authenticator_data: &[u8],
        _client_data_json: &[u8],
        signature: &[u8],
    ) -> Result<(), IdentityError> {
        (signature == rtk_crypto::sha256(&[challenge.as_slice(), cose_key].concat()))
            .then_some(())
            .ok_or(IdentityError::SignatureInvalid)
    }
}

/// `presentation` completed with its first-device ceremony, confirmed over `rendering` by the
/// device, and the human's authentication of the enrollment.
fn with_ceremony(
    mut presentation: TicketPresentation,
    key: &SigningKey,
    rendering: &str,
) -> TicketPresentation {
    let proposal = Proposal {
        id: rtk_types::ProposalId::from_bytes([96; 16]),
        class: CeremonyClass::FirstDeviceEnrollment,
        principal: presentation.certificate.statement.principal,
        decision: vec![1],
        created_at: Timestamp::from_millis(100),
        expiry: Timestamp::from_millis(10_000),
    };
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: rendered_digest(&proposal, rendering).unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device: presentation.proof.device,
            confirmed_at: Timestamp::from_millis(101),
        },
        key,
    )
    .unwrap();
    let challenge = FirstDeviceAuthentication {
        ticket: presentation.proof.ticket,
        principal: presentation.certificate.statement.principal,
        device: presentation.proof.device,
        device_key: presentation.proof.device_key,
        controllers: presentation.controllers.clone(),
        recovery_key: presentation.recovery.as_ref().unwrap().key,
        proposal: proposal.id,
    }
    .challenge()
    .unwrap();
    let cose_key = vec![7; 32];
    presentation.authentication = Some(EnrollmentAuthentication {
        assertion: rtk_proto::ControllerSignature::WebAuthn {
            authenticator_data: vec![0; 37],
            client_data_json: b"{}".to_vec(),
            signature: rtk_crypto::sha256(&[challenge.as_slice(), &cose_key].concat()).to_vec(),
        },
        key: KeyMaterial::Passkey {
            credential_id: vec![1],
            cose_key,
        },
    });
    presentation.ceremony = Some(FirstDeviceCeremony {
        proposal,
        confirmation,
    });
    presentation
}

/// Architecture §4.2: a presentation without a ceremony and an authentication keeps the
/// encoding presentations had before them, so the claim sealed to its digest still redeems,
/// and one with them reads back with them.
#[test]
fn a_presentation_without_a_ceremony_keeps_its_earlier_encoding() {
    #[derive(serde::Serialize)]
    struct Earlier<'a> {
        certificate: &'a Signed<DeviceCertificate>,
        controllers: &'a ControllerSet,
        recovery: &'a Option<RecoverySignerBinding>,
        proof: &'a EnrollmentProof,
    }
    #[derive(serde::Serialize)]
    struct Emptied<'a> {
        certificate: &'a Signed<DeviceCertificate>,
        controllers: &'a ControllerSet,
        recovery: &'a Option<RecoverySignerBinding>,
        proof: &'a EnrollmentProof,
        ceremony: Option<FirstDeviceCeremony>,
        authentication: Option<EnrollmentAuthentication>,
    }
    let mut rng = SeededRng::from_u64(11);
    let (principal, device, _) = ids(98);
    let (mut ticket, token) = EnrollmentTicket::issue_default(
        TicketIssuer::Principal(PrincipalId::from_bytes([94; 16])),
        rtk_types::OrgId::from_bytes([94; 16]),
        Some(principal),
        EnrollmentMode::AgentTicket,
        Timestamp::from_millis(100),
        &mut rng,
    )
    .unwrap();
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let current = presentation(&ticket, device, &key, &mut rng, false);
    let earlier = rtk_codec::to_vec(&Earlier {
        certificate: &current.certificate,
        controllers: &current.controllers,
        recovery: &current.recovery,
        proof: &current.proof,
    })
    .unwrap();
    assert_eq!(rtk_codec::to_vec(&current).unwrap(), earlier);
    let decoded: TicketPresentation = rtk_codec::from_slice(&earlier).unwrap();
    assert_eq!(decoded, current);
    assert_eq!(decoded.digest().unwrap(), current.digest().unwrap());
    ticket
        .redeem_presentation(&token, &decoded, None, None, Timestamp::from_millis(102))
        .unwrap();

    // A human's presentation carries its ceremony and authentication.
    let human = with_ceremony(
        presentation(&ticket, device, &key, &mut rng, true),
        &key,
        "Enroll the first device.",
    );
    let bytes = rtk_codec::to_vec(&human).unwrap();
    assert_ne!(bytes.len(), earlier.len());
    assert_eq!(
        rtk_codec::from_slice::<TicketPresentation>(&bytes).unwrap(),
        human
    );
    // The newer fields written empty are not the canonical encoding.
    let emptied = rtk_codec::to_vec(&Emptied {
        certificate: &current.certificate,
        controllers: &current.controllers,
        recovery: &current.recovery,
        proof: &current.proof,
        ceremony: None,
        authentication: None,
    })
    .unwrap();
    assert!(rtk_codec::from_slice::<TicketPresentation>(&emptied).is_err());
}

/// Whoever issues a service's ticket says who holds its keys (§4.1). A device that claims another
/// custody is not that service, and a device that claims an operator needs a ticket that says so.
#[test]
fn a_ticket_is_redeemed_only_with_the_custody_it_names() {
    let mut rng = SeededRng::from_u64(12);
    let (principal, device, _) = ids(99);
    let at = Timestamp::from_millis(102);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let operator: rtk_types::OperatingParty = "Acme Gateways".parse().unwrap();
    let issue = |mode, rng: &mut SeededRng| {
        EnrollmentTicket::issue_default(
            TicketIssuer::Principal(PrincipalId::from_bytes([94; 16])),
            rtk_types::OrgId::from_bytes([94; 16]),
            Some(principal),
            mode,
            Timestamp::from_millis(100),
            rng,
        )
        .unwrap()
    };
    assert_eq!(
        issue(EnrollmentMode::HumanFirstDevice, &mut rng)
            .0
            .operated_by(operator.clone())
            .unwrap_err(),
        IdentityError::PolicyDenied,
        "a human holds their own keys"
    );

    let (mut ticket, token) = issue(EnrollmentMode::AgentTicket, &mut rng);
    let held = presentation(&ticket, device, &key, &mut rng, false);
    let declaring = |custody| {
        let mut declared = held.clone();
        declared.certificate = Signed::sign(
            DeviceCertificate {
                key_custody: custody,
                ..held.certificate.statement.clone()
            },
            &key,
        )
        .unwrap();
        declared
    };
    let operated = declaring(KeyCustody::OperatedBy(operator.clone()));
    let other = declaring(KeyCustody::OperatedBy("Somebody Else".parse().unwrap()));
    let redeem = |ticket: &mut EnrollmentTicket, presented: &TicketPresentation| {
        ticket
            .redeem_presentation(&token, presented, None, None, at)
            .map(drop)
    };
    let refused = Err(IdentityError::NotAdmitted);
    assert_eq!(redeem(&mut ticket, &operated), refused);
    let mut ticket = ticket.operated_by(operator).unwrap();
    assert_eq!(redeem(&mut ticket, &held), refused);
    assert_eq!(redeem(&mut ticket, &other), refused);
    assert!(!ticket.is_used());
    redeem(&mut ticket, &operated).unwrap();
}

#[test]
fn a_ticket_is_redeemed_only_by_a_native_first_device_of_its_principal() {
    let mut rng = SeededRng::from_u64(9);
    let (principal, device, _) = ids(95);
    let issue = |mode, rng: &mut SeededRng| {
        EnrollmentTicket::issue_default(
            TicketIssuer::Principal(PrincipalId::from_bytes([94; 16])),
            rtk_types::OrgId::from_bytes([94; 16]),
            Some(principal),
            mode,
            Timestamp::from_millis(100),
            rng,
        )
        .unwrap()
    };
    let at = Timestamp::from_millis(102);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let (mut ticket, token) = issue(EnrollmentMode::AgentTicket, &mut rng);
    let good = presentation(&ticket, device, &key, &mut rng, false);

    // Refused, and the ticket stays unspent: a certificate for another principal, one that
    // another device admitted, a host-trusting device, and a device key among the controllers.
    let mut other = good.clone();
    other.certificate = Signed::sign(
        DeviceCertificate {
            principal: PrincipalId::from_bytes([96; 16]),
            ..good.certificate.statement.clone()
        },
        &key,
    )
    .unwrap();
    let mut admitted = good.clone();
    admitted.certificate = Signed::sign(
        DeviceCertificate {
            admitted_by: Admitter::Device(rtk_types::DeviceId::from_bytes([97; 16])),
            ..good.certificate.statement.clone()
        },
        &key,
    )
    .unwrap();
    let mut browser = good.clone();
    browser.certificate = Signed::sign(
        DeviceCertificate {
            client_class: ClientClass::HostTrusting,
            ..good.certificate.statement.clone()
        },
        &key,
    )
    .unwrap();
    for refused in [other, admitted, browser] {
        assert_eq!(
            ticket
                .redeem_presentation(&token, &refused, None, None, at)
                .unwrap_err(),
            IdentityError::NotAdmitted
        );
    }
    let mut controlling = good.clone();
    controlling.controllers = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(key.verifying_key()),
            good.controllers.keys()[0].clone(),
        ],
        1,
        2,
    )
    .unwrap();
    assert_eq!(
        ticket
            .redeem_presentation(&token, &controlling, None, None, at)
            .unwrap_err(),
        IdentityError::PolicyDenied
    );
    assert!(!ticket.is_used());
    let claim = ticket
        .redeem_presentation(&token, &good, None, None, at)
        .unwrap();
    assert_eq!(
        (claim.device, claim.device_key),
        (device, key.verifying_key())
    );
    assert_eq!(
        ticket
            .redeem_presentation(&token, &good, None, None, at)
            .unwrap_err(),
        IdentityError::TicketNotUsable
    );

    // A human's first device brings the recovery signer, a set no one key changes, its
    // enrollment ceremony and the human's authentication.
    let (mut human, human_token) = issue(EnrollmentMode::HumanFirstDevice, &mut rng);
    let rendering = "Enroll the first device.";
    let without_recovery = presentation(&human, device, &key, &mut rng, false);
    let mut one_key = presentation(&human, device, &key, &mut rng, true);
    one_key.controllers =
        ControllerSet::new(1, vec![one_key.controllers.keys()[0].clone()], 1, 1).unwrap();
    let one_key = with_ceremony(one_key, &key, rendering);
    let without_ceremony = presentation(&human, device, &key, &mut rng, true);
    let mut without_authentication = with_ceremony(
        presentation(&human, device, &key, &mut rng, true),
        &key,
        rendering,
    );
    without_authentication.authentication = None;
    for refused in [
        without_recovery,
        one_key,
        without_ceremony,
        without_authentication,
    ] {
        assert_eq!(
            human
                .redeem_presentation(
                    &human_token,
                    &refused,
                    Some(rendering),
                    Some(&TestWebAuthn),
                    at
                )
                .unwrap_err(),
            IdentityError::PolicyDenied
        );
    }
    let complete = with_ceremony(
        presentation(&human, device, &key, &mut rng, true),
        &key,
        rendering,
    );
    let proposal = complete.ceremony.as_ref().unwrap().proposal.id;
    // A confirmation of another rendering is not this ceremony.
    assert_eq!(
        human
            .redeem_presentation(
                &human_token,
                &complete,
                Some("Something else."),
                Some(&TestWebAuthn),
                at
            )
            .unwrap_err(),
        IdentityError::CeremonyRequired { proposal }
    );
    // Without the adopted WebAuthn verifier, no human is enrolled.
    assert_eq!(
        human
            .redeem_presentation(&human_token, &complete, Some(rendering), None, at)
            .unwrap_err(),
        IdentityError::WebAuthnUnavailable
    );
    assert_eq!(
        IdentityError::WebAuthnUnavailable.outcome(),
        rtk_types::Outcome::CapabilityAbsent
    );
    // An assertion over another enrollment is refused.
    let mut forged = complete.clone();
    forged.controllers = presentation(&human, device, &key, &mut rng, true).controllers;
    assert_eq!(
        human
            .redeem_presentation(
                &human_token,
                &forged,
                Some(rendering),
                Some(&TestWebAuthn),
                at
            )
            .unwrap_err(),
        IdentityError::SignatureInvalid
    );
    assert!(!human.is_used());
    assert!(
        human
            .redeem_presentation(
                &human_token,
                &complete,
                Some(rendering),
                Some(&TestWebAuthn),
                at
            )
            .is_ok()
    );
}

#[test]
fn device_rotation_is_signed_by_the_current_device_and_updates_the_set() {
    let mut rng = SeededRng::from_u64(8);
    let (principal, device, _) = ids(100);
    let old = SigningKey::generate(&mut rng, KeyClass::Device);
    let first = certificate(principal, device, &old, Admitter::Device(device));
    let mut set = DeviceSet::from_initial(
        Signed::sign(first, &old).unwrap(),
        &old.verifying_key(),
        None,
    )
    .unwrap();
    let new = SigningKey::generate(&mut rng, KeyClass::Device);
    let rotation =
        DeviceKeyRotation::sign(principal, device, &old, &new, Timestamp::from_millis(2)).unwrap();
    assert!(rotation.verify(ids(101).0).is_err());
    let mut incomplete = rotation.clone();
    incomplete.new_signature = incomplete.old_signature;
    assert_eq!(
        set.apply_device_key_rotation(incomplete),
        Err(IdentityError::SignatureInvalid)
    );
    assert_eq!(set.active_with(&old.verifying_key()), Some(device));
    set.apply_device_key_rotation(rotation).unwrap();
    assert_eq!(
        set.device(device).unwrap().current_key(),
        new.verifying_key()
    );

    let outsider = SigningKey::generate(&mut rng, KeyClass::Device);
    let forged = DeviceKeyRotation::sign(
        principal,
        device,
        &outsider,
        &old,
        Timestamp::from_millis(3),
    )
    .unwrap();
    assert!(set.apply_device_key_rotation(forged).is_err());

    let fresh = SigningKey::generate(&mut rng, KeyClass::Device);
    let backdated =
        DeviceKeyRotation::sign(principal, device, &new, &fresh, Timestamp::from_millis(1))
            .unwrap();
    assert_eq!(
        set.apply_device_key_rotation(backdated),
        Err(IdentityError::DeviceSetConflict)
    );
    let same_timestamp =
        DeviceKeyRotation::sign(principal, device, &new, &fresh, Timestamp::from_millis(2))
            .unwrap();
    assert_eq!(
        set.apply_device_key_rotation(same_timestamp),
        Err(IdentityError::DeviceSetConflict)
    );

    let backward =
        DeviceKeyRotation::sign(principal, device, &new, &old, Timestamp::from_millis(3)).unwrap();
    assert_eq!(
        set.apply_device_key_rotation(backward),
        Err(IdentityError::DeviceSetConflict)
    );
    let reused =
        DeviceKeyRotation::sign(principal, device, &new, &new, Timestamp::from_millis(4)).unwrap();
    assert_eq!(
        set.apply_device_key_rotation(reused),
        Err(IdentityError::DeviceSetConflict)
    );
    assert_eq!(
        set.device(device).unwrap().current_key(),
        new.verifying_key()
    );
}

#[test]
fn recovery_veto_survives_replay_after_the_window() {
    let mut rng = SeededRng::from_u64(9);
    let (principal, device, _) = ids(110);
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let device_set = DeviceSet::from_initial(
        Signed::sign(
            certificate(principal, device, &device_key, Admitter::Device(device)),
            &device_key,
        )
        .unwrap(),
        &device_key.verifying_key(),
        None,
    )
    .unwrap();
    let event = recovery_event(
        principal,
        RecoveryEventKind::RecoveredWithRecoveryKey,
        Some(device),
        None,
        Timestamp::UNIX_EPOCH,
        Timestamp::from_millis(100),
        DurationMs::from_hours(24),
    )
    .unwrap();
    let veto = Signed::sign(
        DeviceControllerVeto {
            signer: device_key.verifying_key(),
            principal,
            change: event.digest().unwrap(),
        },
        &device_key,
    )
    .unwrap();
    assert_eq!(
        evaluate_recovery(
            event.clone(),
            event.sequenced_at.into(),
            Timestamp::from_millis(101),
            &[(veto.clone(), Timestamp::from_millis(101).into())],
            &[],
            &device_set,
        )
        .unwrap(),
        RecoveryDecision::Vetoed
    );
    for veto_at in [
        event.window_ends(),
        event
            .window_ends()
            .saturating_add(DurationMs::from_millis(1)),
    ] {
        assert!(matches!(
            evaluate_recovery(
                event.clone(),
                event.sequenced_at.into(),
                event
                    .window_ends()
                    .saturating_add(DurationMs::from_millis(1)),
                &[(veto.clone(), veto_at.into())],
                &[],
                &device_set
            )
            .unwrap(),
            RecoveryDecision::Applied(_)
        ));
    }
    assert!(matches!(
        evaluate_recovery(
            event.clone(),
            event.sequenced_at.into(),
            Timestamp::from_millis(100 + 24 * 3_600_000 + 1),
            &[(veto.clone(), Timestamp::from_millis(101).into())],
            &[],
            &device_set,
        ),
        Ok(RecoveryDecision::Vetoed)
    ));
}

#[test]
fn revocation_effects_follow_the_canonical_target_scope() {
    let principal = PrincipalId::from_bytes([120; 16]);
    let external = RevocationRecord {
        id: rtk_proto::RevocationId::from_bytes([1; 16]),
        target: RevocationTarget::ExternalBinding {
            principal,
            key: rtk_proto::ControllerKeyId::from_bytes([2; 32]),
        },
        sequenced_at: Timestamp::from_millis(10),
        compromised_since: None,
        journal_position: Some(rtk_types::Seq(7)),
    };
    let effects = revocation_effects(&external).unwrap();
    assert!(!effects.end_sessions && !effects.remove_from_spaces && !effects.revoke_custodian);
    let uncommitted = RevocationRecord {
        journal_position: None,
        ..external.clone()
    };
    assert!(revocation_effects(&uncommitted).is_err());
    let principal_record = RevocationRecord {
        target: RevocationTarget::Principal(principal),
        ..external
    };
    assert!(
        revocation_effects(&principal_record)
            .unwrap()
            .revoke_custodian
    );
}

#[test]
fn attestation_requires_real_signatures_and_role_binding_state_is_monotone() {
    let mut rng = SeededRng::from_u64(10);
    let principal = PrincipalId::from_bytes([130; 16]);
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let external = SigningKey::generate(&mut rng, KeyClass::Controller);
    // With `controller`, the two keys of the set that put the binding in force at once (F1).
    let cosigner = SigningKey::generate(&mut rng, KeyClass::Controller);
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    let attestation = IdentityAttestation::sign_ed25519(
        principal,
        key.clone(),
        Timestamp::from_millis(1),
        Timestamp::from_millis(1000),
        &controller,
        &external,
        None,
    )
    .unwrap();
    let controller_set = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(controller.verifying_key()),
            KeyMaterial::Ed25519(cosigner.verifying_key()),
        ],
        1,
        1,
    )
    .unwrap();
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(rtk_proto::RoleBinding {
                role: BindingRole::Controller,
                key: key.clone(),
                validity_start: Timestamp::from_millis(1),
                expiry: Timestamp::from_millis(1000),
                status_sources: Vec::new(),
            }),
            signed_at: Timestamp::from_millis(1),
        },
        &[&controller, &cosigner],
    )
    .unwrap();
    let mut binding = ExternalRoleBinding::new_verified_ed25519(
        principal,
        BindingRole::Controller,
        attestation,
        &controller_set,
        &[],
        &authorization,
        &external.verifying_key(),
        Timestamp::from_millis(2),
        None,
        Timestamp::from_millis(2),
        DurationMs::from_hours(1),
        None,
        None,
    )
    .unwrap();
    let revocation = binding
        .revocation_statement(Some(Timestamp::from_millis(200)))
        .unwrap();
    binding
        .revoke_by_controllers(
            &revocation,
            &[(
                KeyMaterial::Ed25519(controller.verifying_key())
                    .id()
                    .unwrap(),
                ControllerSignature::Ed25519(
                    controller.sign(BINDING_REVOCATION, &revocation).unwrap(),
                ),
            )],
            &controller_set,
            &[],
            Timestamp::from_millis(500),
            Timestamp::from_millis(500),
            Timestamp::from_millis(500),
            DurationMs::from_hours(1),
            None,
        )
        .unwrap();
    assert_eq!(
        binding.state(
            Timestamp::from_millis(300),
            DurationMs::from_hours(1),
            Timestamp::from_millis(300),
            Timestamp::from_millis(300),
            DurationMs::from_hours(1)
        ),
        Ok(BindingState::Suspect)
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
                    controller.sign(BINDING_REVOCATION, &revocation).unwrap(),
                ),
            )],
            &controller_set,
            &[],
            Timestamp::from_millis(200),
            Timestamp::from_millis(500),
            Timestamp::from_millis(500),
            DurationMs::from_hours(1),
            None,
        )
        .unwrap();
    assert_eq!(
        binding.state(
            Timestamp::from_millis(300),
            DurationMs::from_hours(1),
            Timestamp::from_millis(300),
            Timestamp::from_millis(300),
            DurationMs::from_hours(1),
        ),
        Ok(BindingState::Revoked)
    );
    // The log's clock may be a minute ahead, and no more (§3.9).
    let headed = |head| {
        binding.state(
            Timestamp::from_millis(300),
            DurationMs::from_hours(1),
            Timestamp::from_millis(300),
            Timestamp::from_millis(head),
            DurationMs::from_hours(1),
        )
    };
    assert_eq!(headed(60_300), Ok(BindingState::Revoked));
    assert_eq!(headed(60_301), Err(IdentityError::PolicyInputStale));
    assert_eq!(
        binding
            .state(
                Timestamp::from_millis(300),
                DurationMs::from_hours(1),
                Timestamp::from_millis(300),
                Timestamp::from_millis(0),
                DurationMs::from_millis(1),
            )
            .unwrap_err(),
        IdentityError::PolicyInputStale
    );
    assert_eq!(
        binding
            .state(
                Timestamp::from_millis(300),
                DurationMs::from_days(8),
                Timestamp::from_millis(300),
                Timestamp::from_millis(300),
                DurationMs::from_hours(1),
            )
            .unwrap_err(),
        IdentityError::BoundViolated(rtk_types::Param::ExternalKeyStatusPolling)
    );
}

#[test]
fn pre_send_hold_and_recovery_authority_are_explicit() {
    assert_eq!(
        pre_send_check(
            SendSnapshot {
                membership_generation: 1,
                destination_generation: 1
            },
            SendSnapshot {
                membership_generation: 2,
                destination_generation: 1
            },
            ExpansionPolicy::Hold,
        ),
        PreSendDecision::Paused
    );
    let proposal = Proposal {
        id: rtk_types::ProposalId::from_bytes([151; 16]),
        class: CeremonyClass::DestinationGrowth,
        principal: PrincipalId::from_bytes([152; 16]),
        decision: Vec::new(),
        created_at: Timestamp::from_millis(1),
        expiry: Timestamp::from_millis(1000),
    };
    assert!(matches!(
        confirm_expansion(
            PreSendDecision::Paused,
            &proposal,
            "growth",
            None,
            None,
        ),
        Err(IdentityError::CeremonyRequired { proposal: id }) if id == proposal.id
    ));
    let mut rng = SeededRng::from_u64(64);
    let device = rtk_types::DeviceId::from_bytes([183; 16]);
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let device_set = DeviceSet::from_initial(
        Signed::sign(
            certificate(
                proposal.principal,
                device,
                &device_key,
                Admitter::Device(device),
            ),
            &device_key,
        )
        .unwrap(),
        &device_key.verifying_key(),
        None,
    )
    .unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: CeremonyClass::DestinationGrowth,
            decision: CeremonyDecision::Confirm,
            rendered: rendered_digest(&proposal, "growth").unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device,
            confirmed_at: Timestamp::from_millis(2),
        },
        &device_key,
    )
    .unwrap();
    assert_eq!(
        confirm_expansion(
            PreSendDecision::Paused,
            &proposal,
            "growth",
            Some(&confirmation),
            Some(&device_set),
        )
        .unwrap(),
        PreSendDecision::Send
    );
    let proposal = Proposal {
        class: CeremonyClass::HumanApproval,
        ..proposal
    };
    let human_confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: CeremonyClass::HumanApproval,
            decision: CeremonyDecision::Confirm,
            rendered: rendered_digest(&proposal, "human approval").unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device,
            confirmed_at: Timestamp::from_millis(2),
        },
        &device_key,
    )
    .unwrap();
    assert!(
        require_human_separation(
            Some(&human_confirmation),
            Some(&device_set),
            &proposal,
            "human approval",
        )
        .is_ok()
    );
    assert!(
        authorize_recovery(
            RecoveryLossCase::ReplaceDevice,
            RecoveryAuthority::SurvivingDevice(rtk_types::DeviceId::from_bytes([1; 16]))
        )
        .is_ok()
    );
    assert!(
        authorize_recovery(RecoveryLossCase::Reissue, RecoveryAuthority::RecoverySigner).is_err()
    );
}

#[test]
fn join_state_denies_and_lapses_airlock_before_commit() {
    assert_eq!(
        JoinState::invited(
            rtk_proto::ConsentDecision::Deny,
            Timestamp::from_millis(1),
            DurationMs::from_hours(1),
        ),
        JoinState::Ended
    );
    let held = JoinState::invited(
        rtk_proto::ConsentDecision::Ask,
        Timestamp::from_millis(1),
        DurationMs::from_hours(1),
    );
    assert_eq!(
        held.clone().lapse(Timestamp::from_millis(3_600_001)),
        JoinState::Ended
    );
    assert_eq!(held.decline(), JoinState::Ended);
}

#[test]
fn recovery_device_replacement_text_names_all_devices() {
    let principal = PrincipalId::from_bytes([176; 16]);
    let event = recovery_device_replacement_event(
        principal,
        rtk_types::DeviceId::from_bytes([177; 16]),
        rtk_types::DeviceId::from_bytes([178; 16]),
        rtk_types::DeviceId::from_bytes([179; 16]),
        None,
        Timestamp::from_millis(1),
        Timestamp::from_millis(1),
        DurationMs::from_hours(24),
    )
    .unwrap();
    let text = member_visible_text_named(&event, "Alice", None);
    assert!(text.starts_with("Alice added device device:"));
    assert!(text.contains("(approved by device:"));
    assert!(text.contains("and removed device:"));
}

#[test]
fn human_enrollment_requires_a_signed_first_device_ceremony() {
    let mut rng = SeededRng::from_u64(12);
    let (principal, first_device, _) = ids(160);
    let working = SigningKey::generate(&mut rng, KeyClass::Controller);
    let recovery_controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let ceremony_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let proposal = Proposal {
        id: rtk_types::ProposalId::from_bytes([161; 16]),
        class: CeremonyClass::FirstDeviceEnrollment,
        principal,
        decision: Vec::new(),
        created_at: Timestamp::from_millis(1),
        expiry: Timestamp::from_millis(1000),
    };
    let rendered = "I acknowledge recovery-code loss";
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: CeremonyClass::FirstDeviceEnrollment,
            decision: CeremonyDecision::Confirm,
            rendered: rendered_digest(&proposal, rendered).unwrap(),
            channel: CeremonyChannel::SeparateDevice,
            device: first_device,
            confirmed_at: Timestamp::from_millis(2),
        },
        &ceremony_key,
    )
    .unwrap();
    let code = RecoveryCode::generate(&mut rng);
    let (plan, _) = prepare_human_enrollment(
        principal,
        first_device,
        working.verifying_key(),
        recovery_controller.verifying_key(),
        code,
        &proposal,
        &confirmation,
        &ceremony_key.verifying_key(),
        rendered,
    )
    .unwrap();
    assert_eq!(plan.controller_set.keys().len(), 2);
    assert!(matches!(
        prepare_human_enrollment(
            principal,
            first_device,
            working.verifying_key(),
            working.verifying_key(),
                RecoveryCode::generate(&mut rng),
            &proposal,
            &confirmation,
            &ceremony_key.verifying_key(),
            rendered,
        ),
        Err(IdentityError::CeremonyRequired { proposal: id }) if id == proposal.id
    ));

    let confirmation_for = |proposal: &Proposal, class: CeremonyClass, confirmed_at: u64| {
        Signed::sign(
            CeremonyConfirmation {
                proposal: proposal.id,
                class,
                decision: CeremonyDecision::Confirm,
                rendered: rendered_digest(proposal, rendered).unwrap(),
                channel: CeremonyChannel::SeparateDevice,
                device: first_device,
                confirmed_at: Timestamp::from_millis(confirmed_at),
            },
            &ceremony_key,
        )
        .unwrap()
    };
    for (proposal, class, confirmed_at) in [
        (proposal.clone(), CeremonyClass::FirstDeviceEnrollment, 1000),
        (proposal.clone(), CeremonyClass::FirstDeviceEnrollment, 0),
        (
            Proposal {
                principal: PrincipalId::from_bytes([162; 16]),
                ..proposal.clone()
            },
            CeremonyClass::FirstDeviceEnrollment,
            2,
        ),
        (
            Proposal {
                class: CeremonyClass::HumanApproval,
                ..proposal.clone()
            },
            CeremonyClass::FirstDeviceEnrollment,
            2,
        ),
    ] {
        let signed = confirmation_for(&proposal, class, confirmed_at);
        assert!(
            prepare_human_enrollment(
                principal,
                first_device,
                working.verifying_key(),
                recovery_controller.verifying_key(),
                RecoveryCode::generate(&mut rng),
                &proposal,
                &signed,
                &ceremony_key.verifying_key(),
                rendered,
            )
            .is_err()
        );
    }
}

proptest::proptest! {
    #[test]
    fn handle_normalization_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let input = String::from_utf8_lossy(&bytes);
        let _ = normalize_handle(&input);
    }
}

/// §4.5, §8.6. A late reader must judge the deletion by the signed receipt.
#[test]
fn burn_cutover_is_at_the_receipt_even_for_an_old_rotation_date() {
    let stamp = Timestamp::from_millis;
    let receipt = stamp(500_000);
    assert!(history::previous_key_may_burn(
        receipt,
        stamp(400_000),
        stamp(450_000)
    ));
    assert!(history::previous_key_may_burn(
        receipt,
        receipt,
        stamp(800_000)
    ));
    assert!(!history::previous_key_may_burn(
        receipt,
        receipt,
        stamp(800_001)
    ));
    assert!(!history::previous_key_may_burn(
        receipt,
        stamp(500_001),
        stamp(500_002)
    ));
}

#[test]
fn a_removed_device_keeps_every_key_it_owned() {
    let mut rng = SeededRng::from_u64(430);
    let (principal, first, _) = ids(1);
    let owner = SigningKey::generate(&mut rng, KeyClass::Device);
    let signer = owner.verifying_key();
    let by = Admitter::Device(first);
    let issue =
        |id, key: &SigningKey| Signed::sign(certificate(principal, id, key, by), &owner).unwrap();
    let mut set = DeviceSet::from_initial(issue(first, &owner), &signer, None).unwrap();
    let second = ids(2).1;
    let old = SigningKey::generate(&mut rng, KeyClass::Device);
    let new = SigningKey::generate(&mut rng, KeyClass::Device);
    let at = Timestamp::from_millis;
    let admitted = issue(second, &old);
    let evidence = rtk_identity::DeviceProof::direct(&admitted, &old).unwrap();
    set.admit_certificate(admitted.clone(), &signer, &evidence, at(2))
        .unwrap();
    let change = DeviceKeyRotation::sign(principal, second, &old, &new, at(3)).unwrap();
    set.apply_device_key_rotation(change).unwrap();
    assert_eq!(
        set.validate_certificate(&admitted, &signer, at(4))
            .unwrap()
            .device_key,
        new.verifying_key()
    );
    let removal = DeviceSetRemoval {
        ground: None,
        principal,
        device: second,
        removed_at: at(5),
    };
    set.remove(Signed::sign(removal, &owner).unwrap(), &signer)
        .unwrap();
    for key in [&old, &new] {
        let candidate = issue(ids(3).1, key);
        assert_eq!(
            set.validate_certificate(&candidate, &signer, at(6)),
            Err(IdentityError::DeviceSetConflict)
        );
        let evidence = rtk_identity::DeviceProof::direct(&candidate, key).unwrap();
        assert_eq!(
            set.admit_certificate(candidate, &signer, &evidence, at(6)),
            Err(IdentityError::DeviceSetConflict)
        );
        let rotation = DeviceKeyRotation::sign(principal, first, &owner, key, at(6)).unwrap();
        assert_eq!(
            set.apply_device_key_rotation(rotation),
            Err(IdentityError::DeviceSetConflict)
        );
        assert_eq!(set.active_with(&key.verifying_key()), None);
        assert!(set.had(second, &key.verifying_key()));
    }
    assert_eq!(set.entries().len(), 4);
}
