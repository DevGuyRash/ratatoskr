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

pub(super) fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    now: Timestamp,
    member: SigningKey,
    candidate: Signed<DeviceCertificate>,
    kt: KtAdmissionEvidence,
) -> Result<(), Error> {
    recovery(results)?;
    let inviter = SigningKey::generate(rng, KeyClass::Device);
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
    let package = KeyPackageRef([2; 32]);
    let expiry = now.saturating_add(DurationMs::from_mins(15));
    let signed = sign_join_consent(
        JoinConsent {
            space: space(),
            key_package_ref: package,
            inviter_principal: p(1),
            expiry,
            redemption: None,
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
        kt,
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
        sequenced_at: now,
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

    use rtk_links::admission::{AdmissionContext, render_ceremony, verify_ceremony};
    use rtk_proto::{
        CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, Proposal,
        rendered_digest,
    };
    let context = AdmissionContext::Request {
        request: request(),
        space: space(),
        requester: p(2),
        key: add.kt.device_key.to_bytes(),
        key_package: package,
    };
    let proposal = Proposal {
        id: rtk_types::ProposalId::from_bytes([42; 16]),
        class: CeremonyClass::HostConfidentialJoin,
        principal: p(1),
        decision: rtk_codec::to_vec(&context)?,
        created_at: now,
        expiry,
    };
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            device: d(1),
            decision: CeremonyDecision::Confirm,
            channel: CeremonyChannel::SeparateDevice,
            confirmed_at: now,
            rendered: rendered_digest(&proposal, &render_ceremony(&context)?)?,
        },
        &inviter,
    )?;
    let ceremony = verify_ceremony(
        &proposal,
        Some(&confirmation),
        &add.committer_device_set,
        &context,
        now,
    )?;
    let mut federated = airlock.clone();
    let mut wrong = add.clone();
    wrong.kt.device_key = inviter.verifying_key();
    let federated_join = refused(
        federated.approve(&opened, &wrong, &policy, Some(&ceremony), now),
        Outcome::NotAdmitted,
    ) && federated.state(now) == AirlockState::Pending
        && federated
            .approve(&opened, &add, &policy, Some(&ceremony), now)
            .is_ok()
        && federated.state(now) == AirlockState::Admitted
        && federated.validate_commit(&add, &policy, now).is_ok();
    let mut ordinary = add.clone();
    ordinary.label = ConfidentialityLabel::Sealed;
    super::admission::host_redeems(results, rng, now, &ordinary, &member, &policy)?;
    results.insert(
        "H-ADM-8",
        vec![
            check(crate::coverage::FEDERATED_JOIN, federated_join),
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
    // A commit is judged at the time it was sequenced, however late a member reads it.
    let mut late = add.clone();
    late.sequenced_at = expiry;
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
                rejected(&late, expiry, AdmissionCheck::JoinConsent),
            ),
            check(
                "a commit made before the deadline stands when it is read at the deadline",
                validate_add_commit(&add, &policy, expiry).is_ok(),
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
    let max_age = freshness_limit(rtk_types::Param::KtMaxStaleness)?;
    for (class, direct, bridged) in [
        (
            ClientClass::Native,
            crate::coverage::DIRECT_NATIVE,
            crate::coverage::BRIDGED_NATIVE,
        ),
        (
            ClientClass::HostTrusting,
            crate::coverage::DIRECT_HOST,
            crate::coverage::BRIDGED_HOST,
        ),
    ] {
        let mut request = add.clone();
        let mut device = request.certificate.statement.clone();
        device.client_class = class;
        request.certificate = Signed::sign(device, &member)?;
        request.device_set =
            DeviceSet::from_initial(request.certificate.clone(), &member.verifying_key(), None)?;
        // Keep the invitation live while crossing the KT freshness boundary.
        request.kt_max_staleness = DurationMs::from_secs(1);
        for (criterion, allowed, denied) in [
            (
                direct,
                MembershipLock::Pair {
                    first: p(1),
                    second: p(2),
                },
                MembershipLock::Pair {
                    first: p(1),
                    second: p(3),
                },
            ),
            (
                bridged,
                MembershipLock::BridgedPair {
                    parties: [p(1), p(2), p(3)].into(),
                },
                MembershipLock::BridgedPair {
                    parties: [p(1), p(3), p(4)].into(),
                },
            ),
        ] {
            request.label = ConfidentialityLabel::HostConfidential;
            request.lock = allowed;
            let confidential = if class == ClientClass::Native {
                validate_add_commit(&request, &policy, now).is_ok()
            } else {
                rejected(&request, now, AdmissionCheck::ClientClass)
            };
            request.label = ConfidentialityLabel::Sealed;
            let edge = request.kt.head_at.saturating_add(request.kt_max_staleness);
            let sealed = request.witness_k == 2
                && request.kt.witness_operators.len() == 2
                && validate_add_commit(&request, &policy, edge).is_ok();
            let stale = validate_add_commit(
                &request,
                &policy,
                edge.saturating_add(DurationMs::from_millis(1)),
            );
            let mut relaxed = request.clone();
            relaxed.witness_k = 1;
            let witness = validate_add_commit(&relaxed, &policy, now);
            relaxed.witness_k = request.witness_k;
            relaxed.kt_max_staleness = max_age;
            let at_limit = validate_add_commit(&relaxed, &policy, now).is_ok();
            relaxed.kt_max_staleness = max_age.saturating_add(DurationMs::from_millis(1));
            let age = validate_add_commit(&relaxed, &policy, now);
            super::exports::run(checks, &request, &policy, &member, rng, now)?;
            request.lock = denied;
            checks.push(check(
                criterion,
                confidential
                    && sealed
                    && at_limit
                    && matches!(
                        &stale,
                        Err(IdentityError::AdmissionRejected {
                            check: AdmissionCheck::KeyTransparency
                        })
                    )
                    && refused(stale, Outcome::NotAdmitted)
                    && refused(
                        witness,
                        Outcome::BoundViolated {
                            parameter: rtk_types::Param::KtWitnessK,
                        },
                    )
                    && refused(
                        age,
                        Outcome::BoundViolated {
                            parameter: rtk_types::Param::KtMaxStaleness,
                        },
                    )
                    && rejected(&request, now, AdmissionCheck::MembershipCriteria),
            ));
        }
    }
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

    super::controllers::run(results, rng, &add.committer_device_set, &inviter, now)?;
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

fn recovery(results: &mut Results) -> Result<(), Error> {
    use rtk_identity::{
        KeyAdmissionStatus, SafeRejoinDecision, SafeRejoinInput, WorkspaceIdentity,
        safe_rejoin_decision,
    };
    use rtk_secrets::{
        CustodianId, SliceId,
        budget::{BudgetMode, BudgetPolicy, CountBudget, SliceGrant},
    };
    let identity = WorkspaceIdentity {
        device: d(1),
        machine_binding: [1; 32],
        state_counter: 7,
        secret_handles: vec![],
    };
    let backup = rtk_codec::to_vec(&identity)?;
    let copy: WorkspaceIdentity =
        rtk_codec::from_slice(&rtk_codec::to_vec(&identity.advance(9)?)?)?;
    let checks = results.entry("H-REST-5").or_default();
    checks.push(check(
        "a copied workspace on another machine requires new enrollment",
        copy.load([2; 32], 9).is_err_and(|e| {
            e.workspace_remedy()
                .is_some_and(|r| r.command() == "rtk enroll --new-device")
        }),
    ));
    let current = copy.load([1; 32], 9)?;
    // The workspace reference is the high water mark. The observed endpoint
    // counter comes from the older backup, not from the hardware counter.
    let old: WorkspaceIdentity = rtk_codec::from_slice(&backup)?;
    let restored = copy.load(old.machine_binding, old.state_counter)?;
    let snapshot = SafeRejoinInput {
        local_generation: restored.counter,
        broker_generation: current.counter,
        hardware_counter: Some(current.counter),
        local_epoch: 3,
        broker_epoch: 4,
        queued_handshakes: 1,
        checkpoint_generation: None,
        key_status: KeyAdmissionStatus::Active,
    };
    checks.push(check(
        "the original accepts its queued handshake but a rolled-back copy must rejoin",
        !current.restored
            && restored.counter == 7
            && restored.restored
            && restored.device == current.device
            && safe_rejoin_decision(SafeRejoinInput {
                local_generation: current.counter,
                ..snapshot
            })? == SafeRejoinDecision::Normal
            && safe_rejoin_decision(snapshot)? == SafeRejoinDecision::Restored,
    ));
    for key_status in [KeyAdmissionStatus::Revoked, KeyAdmissionStatus::Suspect] {
        checks.push(check(
            "a restored copy with a revoked or suspect key requires readmission",
            safe_rejoin_decision(SafeRejoinInput {
                key_status,
                ..snapshot
            })? == SafeRejoinDecision::ReadmissionRequired,
        ));
    }
    let checks = results.entry("H-REST-3").or_default();
    checks.push(check(
        "a signed broker record behind hardware cannot authorize resumption",
        safe_rejoin_decision(SafeRejoinInput {
            local_generation: 9,
            broker_generation: 8,
            ..snapshot
        })? == SafeRejoinDecision::BrokerRegressed,
    ));
    let owner = CustodianId([1; 32]);
    let other = CustodianId([2; 32]);
    let mut budget = CountBudget::new(
        &BudgetPolicy {
            carry: None,
            grown: None,
            mode: BudgetMode::Partitioned,
            count: Some(6),
            slices: vec![
                SliceGrant {
                    id: SliceId([1; 16]),
                    custodian: owner,
                    size: 2,
                },
                SliceGrant {
                    id: SliceId([3; 16]),
                    custodian: other,
                    size: 4,
                },
            ],
        },
        BTreeSet::from([owner, other]),
    )?;
    budget.transfer(
        other,
        SliceId([3; 16]),
        SliceGrant {
            id: SliceId([2; 16]),
            custodian: owner,
            size: 2,
        },
    )?;
    budget.spend_partitioned(owner, SliceId([1; 16]))?;
    let before = budget.remaining(owner);
    budget.discard_restored_slices(owner);
    checks.push(check(
        "restore discards every local slice and preserves another custodian's allowance",
        before == Some(3)
            && budget.remaining(owner) == Some(0)
            && budget.remaining(other) == Some(2)
            && [1, 2].into_iter().all(|n| {
                refused(
                    budget.spend_partitioned(owner, SliceId([n; 16])),
                    Outcome::SecretBudgetExhausted,
                )
            })
            && budget.spend_partitioned(other, SliceId([3; 16])).is_ok(),
    ));
    Ok(())
}
