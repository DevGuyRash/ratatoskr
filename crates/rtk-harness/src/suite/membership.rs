//! Signed Add decisions, admission ceremonies, and join-link ceilings (§4.3, §6.11, §13.5, §21.2).
use super::*;
use rtk_crypto::X25519Secret;
use rtk_identity::{
    AdmissionCheck, AdmissionRequest, AdmissionRight, CommitterAdmission, DeviceSet,
    EndpointAdmissionPolicy, IdentityError, KtAdmissionEvidence, MembershipLock,
    VerifiedJoinConsent, sign_join_consent, validate_add_commit,
};
use rtk_links::{
    admission::{AdmissionKey, Airlock, AirlockState, seal_request},
    discovery::RateDecision,
};
use rtk_policy::{
    JoinPolicy, LinkForbiddenReason, LinkRequest, LinkVerb, LinkVerdict, OperationRegistry,
    PolicyError, evaluate_link,
};
use rtk_proto::{Admitter, DeviceCertificate, JoinConsent, JoinMode, KeyPackageRef};
use rtk_types::{ClientClass, Confidentiality, Discoverability, KeyCustody, LinkLevel, ReachClass};

pub(super) fn run(results: &mut Results, rng: &mut SeededRng, now: Timestamp) -> Result<(), Error> {
    let inviter = SigningKey::generate(rng, KeyClass::Device);
    let member = SigningKey::generate(rng, KeyClass::Device);
    let certificate = |principal, device, key: &SigningKey, key_custody| {
        Signed::sign(
            DeviceCertificate {
                principal,
                device,
                device_key: key.verifying_key(),
                client_class: ClientClass::Native,
                key_custody,
                admitted_by: Admitter::Device(device),
                issued_at: now,
            },
            key,
        )
    };
    let committer_certificate = certificate(p(1), d(1), &inviter, KeyCustody::PrincipalHeld)?;
    let candidate = certificate(p(2), d(2), &member, KeyCustody::PrincipalHeld)?;
    let package = KeyPackageRef([2; 32]);
    let expiry = now.saturating_add(DurationMs::from_mins(15));
    let signed = sign_join_consent(
        JoinConsent {
            space: space(),
            key_package_ref: package,
            inviter_principal: p(1),
            expiry,
        },
        &member,
    )?;
    let consent =
        VerifiedJoinConsent::verify(&signed, &candidate.statement, space(), package, p(1), now)?;
    let policy = EndpointAdmissionPolicy {
        space: space(),
        generation: 1,
        members: [(d(1), p(1))].into(),
        invite_holders: [p(1)].into(),
        admit_holders: Default::default(),
        approved_joins: Default::default(),
        auto_admit: Default::default(),
    };
    let mut add = AdmissionRequest {
        device_set: DeviceSet::from_initial(candidate.clone(), &member.verifying_key(), None)?,
        certificate: candidate,
        certificate_signer: member.verifying_key(),
        kt: KtAdmissionEvidence {
            device: d(2),
            device_key: member.verifying_key(),
            head_at: now,
            witness_operators: vec!["east".into(), "west".into()],
            host_operator: None,
            identity_authority_operator: None,
        },
        kt_max_staleness: DurationMs::from_hours(1),
        witness_k: 2,
        committer: Signed::sign(
            CommitterAdmission {
                space: space(),
                candidate_principal: p(2),
                committer_principal: p(1),
                committer: d(1),
                right: AdmissionRight::Invite,
                key_package_ref: package,
                policy_generation: 1,
            },
            &inviter,
        )?,
        policy_generation: 1,
        committer_device_set: DeviceSet::from_initial(
            committer_certificate.clone(),
            &inviter.verifying_key(),
            None,
        )?,
        committer_certificate,
        committer_device_key: inviter.verifying_key(),
        label: ConfidentialityLabel::HostConfidential,
        lock: MembershipLock::None,
        space: space(),
        key_package_ref: package,
        inviter_principal: p(1),
        join_consent: Some(consent),
    };
    let valid = validate_add_commit(&add, &policy, now)?.device() == d(2);
    let rejected = |candidate: &AdmissionRequest, at, expected| {
        matches!(validate_add_commit(candidate, &policy, at),
            Err(IdentityError::AdmissionRejected { check }) if check == expected)
    };
    let key = AdmissionKey::new(X25519Secret::generate(rng), [p(1)].into())?;
    let sealed = seal_request(
        request(),
        space(),
        p(2),
        zeroize::Zeroizing::new(String::new()),
        package,
        ClientClass::Native,
        &key.public_key(),
        now,
    )?;
    let opened = key.open(p(1), &sealed)?;
    let mut airlock = Airlock::submit(
        sealed,
        Discoverability::Unlisted,
        &JoinPolicy {
            mode: JoinMode::RequestToJoin,
            confidentiality: Confidentiality::Sealed,
            host_independent_admission: true,
        },
        RateDecision {
            caller: true,
            identity: true,
            org: true,
        },
        true,
        now,
        &Default::default(),
    )?;

    let mut ordinary = add.clone();
    ordinary.label = ConfidentialityLabel::Sealed;
    results.insert(
        "H-ADM-8",
        vec![
            check(
                "valid Add requires a host-confidential join ceremony",
                valid
                    && refused(
                        airlock.approve(&opened, &add, &policy, None, now),
                        Outcome::NotAdmitted,
                    ),
            ),
            check(
                "no admission without a short-code comparison",
                airlock.state(now) == AirlockState::Pending,
            ),
            check(
                "same sealed request admits without the extra ceremony",
                airlock
                    .approve(&opened, &ordinary, &policy, None, now)
                    .is_ok(),
            ),
        ],
    );
    let mut other = add.clone();
    other.certificate.statement.device = d(3);
    let mut conflict = add.clone();
    conflict.kt.device_key = inviter.verifying_key();
    results.insert(
        "H-ADM-1",
        vec![
            check("untampered certificate admits the intended device", valid),
            check(
                "altered device certificate rejected",
                rejected(&other, now, AdmissionCheck::CertificateChain),
            ),
            check(
                "conflicting witnessed key rejected",
                rejected(&conflict, now, AdmissionCheck::KeyTransparency),
            ),
            check(
                "conflicting commit contradicts the space",
                refused(
                    airlock.validate_commit(&conflict, &policy, now),
                    Outcome::NotAdmitted,
                ) && airlock.state(now) == AirlockState::Contradicted,
            ),
        ],
    );
    let substituted = sign_join_consent(signed.statement.clone(), &inviter)?;
    let mut unsigned = add.clone();
    unsigned.join_consent = None;
    results.insert(
        "H-ADM-6",
        vec![
            check("valid consent before expiry", valid),
            check(
                "an inviter cannot substitute for the invitee",
                VerifiedJoinConsent::verify(
                    &substituted,
                    &add.certificate.statement,
                    space(),
                    package,
                    p(1),
                    now,
                )
                .is_err(),
            ),
            check(
                "missing consent rejected",
                rejected(&unsigned, now, AdmissionCheck::JoinConsent),
            ),
            check(
                "consent expires at its deadline",
                rejected(&add, expiry, AdmissionCheck::JoinConsent),
            ),
        ],
    );

    let checks = results.entry("H-ADM-7").or_default();
    add.lock = MembershipLock::Pair {
        first: p(1),
        second: p(3),
    };
    checks.push(check(
        "third principal rejected",
        rejected(&add, now, AdmissionCheck::MembershipCriteria),
    ));
    add.lock = MembershipLock::Pair {
        first: p(1),
        second: p(2),
    };
    checks.push(check(
        "pair admits the principal-held device",
        validate_add_commit(&add, &policy, now).is_ok(),
    ));
    for operator in ["gateway", "bridge"] {
        let custody = KeyCustody::OperatedBy(operator.parse().map_err(|_| Error::Malformed)?);
        add.certificate = certificate(p(2), d(2), &member, custody)?;
        add.device_set =
            DeviceSet::from_initial(add.certificate.clone(), &member.verifying_key(), None)?;
        checks.push(check(
            &format!("{operator} custody rejected even for a party to the pair"),
            rejected(&add, now, AdmissionCheck::MembershipCriteria),
        ));
    }

    super::controllers::run(results, rng, &add.committer_device_set, now)?;
    let registry = OperationRegistry::core();
    for level in [LinkLevel::L1, LinkLevel::L2] {
        let mut link = LinkRequest {
            level,
            verb: LinkVerb::JoinGuest,
            reader: ReachClass::R3,
            author_allows: true,
            target_host_confidential: true,
            now,
            expiry: Some(expiry),
            ..Default::default()
        };
        let checks = results.entry("H-LNK-4").or_default();
        checks.push(check(
            &format!("{level:?} requires approval on redemption"),
            evaluate_link(&registry, &link)
                == Err(PolicyError::LinkForbidden(
                    LinkForbiddenReason::JoinHostConfidentialWithoutApproval,
                )),
        ));
        link.approve_on_redeem = true;
        checks.push(check(
            &format!("{level:?} with approval for an unlocked space"),
            evaluate_link(&registry, &link)
                .is_ok_and(|decision| decision.verdict == LinkVerdict::SafeOnOpeningPath),
        ));
        link.target_locked = true;
        checks.push(check(
            &format!("{level:?} cannot open a direct or bridged pair"),
            evaluate_link(&registry, &link)
                == Err(PolicyError::LinkForbidden(
                    LinkForbiddenReason::JoinLockedSpace,
                )),
        ));
    }
    Ok(())
}
