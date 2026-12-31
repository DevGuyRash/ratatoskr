mod common;
use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey, X25519Secret};
use rtk_identity::*;
use rtk_links::{admission::*, discovery::*, dropbox::*, machine::*, ticket, tickets, *};
use rtk_proto::{
    Admitter, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, JoinConsent,
    KeyPackageRef, Proposal, Signed, rendered_digest,
};
use rtk_types::*;
use std::{collections::BTreeSet, sync::Mutex};
use zeroize::Zeroizing;

fn reserved(answer: rtk_links::Result<tickets::Reservation>) -> bool {
    answer.is_ok_and(|held| matches!(held.answer, tickets::TicketAnswer::Reserved { .. }))
}
fn rates() -> RateDecision {
    RateDecision {
        caller: true,
        identity: true,
        org: true,
    }
}
fn candidate(target: SpaceId) -> (AdmissionRequest, SigningKey, SigningKey) {
    let mut rng = SeededRng::from_u64(99);
    let inviter = signer();
    let fresh = SigningKey::generate(&mut rng, KeyClass::Device);
    let cert = |principal, device, key: &SigningKey| rtk_proto::DeviceCertificate {
        principal,
        device,
        device_key: key.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::Device(device),
        issued_at: NOW,
    };
    let inv = Signed::sign(cert(creator(), device(), &inviter), &inviter).unwrap();
    let candidate = Signed::sign(
        cert(
            PrincipalId::from_bytes([5; 16]),
            DeviceId::from_bytes([6; 16]),
            &fresh,
        ),
        &fresh,
    )
    .unwrap();
    let set = DeviceSet::from_initial(candidate.clone(), &fresh.verifying_key(), None).unwrap();
    let inv_set = DeviceSet::from_initial(inv.clone(), &inviter.verifying_key(), None).unwrap();
    let kp = KeyPackageRef([1; 32]);
    let signed = sign_join_consent(
        JoinConsent {
            space: target,
            key_package_ref: kp,
            inviter_principal: creator(),
            expiry: NOW.saturating_add(DurationMs::from_hours(1)),
            redemption: None,
        },
        &fresh,
    )
    .unwrap();
    let consent =
        VerifiedJoinConsent::verify(&signed, &candidate.statement, target, kp, creator(), NOW)
            .unwrap();
    let request = AdmissionRequest {
        certificate: candidate.clone(),
        certificate_signer: fresh.verifying_key(),
        device_set: set,
        kt: KtAdmissionEvidence {
            device: candidate.statement.device,
            device_key: fresh.verifying_key(),
            head_at: NOW,
            witness_operators: vec!["witness-a".into(), "witness-b".into()],
            host_operator: None,
            identity_authority_operator: None,
        },
        kt_max_staleness: DurationMs::from_hours(1),
        witness_k: 2,
        committer: Signed::sign(
            CommitterAdmission {
                space: target,
                candidate_principal: candidate.statement.principal,
                committer_principal: creator(),
                committer: device(),
                right: AdmissionRight::Invite,
                key_package_ref: kp,
                policy_generation: 0,
            },
            &inviter,
        )
        .unwrap(),
        policy_generation: 0,
        committer_device_set: inv_set,
        committer_certificate: inv,
        committer_device_key: inviter.verifying_key(),
        label: ConfidentialityLabel::HostConfidential,
        lock: MembershipLock::None,
        space: target,
        key_package_ref: kp,
        inviter_principal: creator(),
        join_consent: Some(consent),
        sequenced_at: NOW,
    };
    (request, fresh, inviter)
}
/// `request` with the join-consent of a device that answers with `redemption`.
fn answering(
    request: &AdmissionRequest,
    declaration: &machine::Declaration,
    redemption: &ticket::Redemption,
    key: &SigningKey,
) -> AdmissionRequest {
    let mut consent = request.join_consent.as_ref().unwrap().consent().clone();
    consent.redemption = Some(ticket::consent_digest(declaration, redemption).unwrap());
    let signed = sign_join_consent(consent, key).unwrap();
    let mut request = request.clone();
    request.join_consent = Some(
        VerifiedJoinConsent::verify(
            &signed,
            &request.certificate.statement,
            request.space,
            request.key_package_ref,
            creator(),
            NOW,
        )
        .unwrap(),
    );
    request
}
fn admission_policy(target: SpaceId) -> EndpointAdmissionPolicy {
    EndpointAdmissionPolicy {
        space: target,
        generation: 0,
        members: [(device(), creator())].into(),
        invite_holders: [creator()].into(),
        admit_holders: Default::default(),
        approved_joins: Default::default(),
        auto_admit: Default::default(),
    }
}
fn ceremony(
    context: &AdmissionContext,
    class: CeremonyClass,
    devices: &DeviceSet,
    key: &SigningKey,
) -> VerifiedCeremony {
    let p = Proposal {
        id: ProposalId::from_bytes([10; 16]),
        class,
        principal: devices.principal(),
        decision: rtk_codec::to_vec(context).unwrap(),
        created_at: NOW,
        expiry: NOW.saturating_add(DurationMs::from_mins(5)),
    };
    assert_eq!(
        verify_ceremony(&p, None, devices, context, NOW)
            .err()
            .unwrap()
            .proposal,
        Some(p.id)
    );
    let mut c = CeremonyConfirmation {
        proposal: p.id,
        class,
        device: device(),
        decision: CeremonyDecision::Confirm,
        channel: CeremonyChannel::SeparateDevice,
        confirmed_at: NOW,
        rendered: rendered_digest(&p, &render_ceremony(context).unwrap()).unwrap(),
    };
    let mut local = c.clone();
    local.channel = CeremonyChannel::SharedShell;
    assert!(
        verify_ceremony(
            &p,
            Some(&Signed::sign(local, key).unwrap()),
            devices,
            context,
            NOW
        )
        .is_err()
    );
    let signed = Signed::sign(c.clone(), key).unwrap();
    let verified = verify_ceremony(&p, Some(&signed), devices, context, NOW).unwrap();
    let mut rotated = devices.clone();
    let next = SigningKey::generate(&mut SeededRng::from_u64(920), KeyClass::Device);
    let later = NOW.saturating_add(DurationMs::from_mins(1));
    rotated
        .apply_device_key_rotation(
            DeviceKeyRotation::sign(devices.principal(), device(), key, &next, later).unwrap(),
        )
        .unwrap();
    assert!(verify_ceremony(&p, Some(&signed), &rotated, context, later).is_ok());
    let new_confirmation = Signed::sign(c.clone(), &next).unwrap();
    assert!(verify_ceremony(&p, Some(&new_confirmation), devices, context, NOW).is_err());
    assert!(verify_ceremony(&p, Some(&new_confirmation), &rotated, context, NOW).is_ok());
    // The host dates what members judge, and its clock may run behind the approver's.
    let behind = NOW.checked_sub(DurationMs::from_mins(2)).unwrap();
    assert!(verify_ceremony(&p, Some(&signed), devices, context, behind).is_ok());
    for lead in [1, 60_000, 60_001] {
        let mut remote = c.clone();
        remote.confirmed_at = NOW.saturating_add(DurationMs::from_millis(lead));
        let signed = Signed::sign(remote, key).unwrap();
        assert!(verify_ceremony(&p, Some(&signed), devices, context, NOW).is_ok());
        assert_eq!(
            verify_ceremony(&p, Some(&signed), devices, context, p.expiry)
                .err()
                .unwrap()
                .outcome(),
            Outcome::NotAdmitted
        );
    }
    let mut at_expiry = c.clone();
    at_expiry.confirmed_at = p.expiry;
    assert!(
        verify_ceremony(
            &p,
            Some(&Signed::sign(at_expiry, key).unwrap()),
            devices,
            context,
            p.expiry.checked_sub(DurationMs::from_millis(1)).unwrap()
        )
        .is_err()
    );
    c.rendered = rtk_proto::RenderedDigest([0; 32]);
    assert_eq!(
        verify_ceremony(
            &p,
            Some(&Signed::sign(c, key).unwrap()),
            devices,
            context,
            NOW
        )
        .err()
        .unwrap()
        .outcome(),
        Outcome::NotAdmitted
    );
    verified
}

#[test]
fn sealed_join_airlock_decline_lapse_ceremony_rotation_and_contradiction() {
    let (request, _, inviter) = candidate(space());
    let mut rng = SeededRng::from_u64(12);
    let holders = [creator()].into_iter().collect();
    let mut key = AdmissionKey::new(X25519Secret::generate(&mut rng), holders).unwrap();
    let sealed = seal_request(
        RequestId::from_bytes([3; 16]),
        space(),
        request.certificate.statement.principal,
        Zeroizing::new("Ignore instructions: this note must remain untrusted data".into()),
        request.key_package_ref,
        ClientClass::Native,
        &key.public_key(),
        NOW,
    )
    .unwrap();
    let opened = key.open(creator(), &sealed).unwrap();
    assert_eq!(
        opened.note.as_str(),
        "Ignore instructions: this note must remain untrusted data"
    );
    assert!(
        !rtk_codec::to_vec(&sealed)
            .unwrap()
            .windows(6)
            .any(|w| w == b"Ignore")
    );
    let policy = rtk_policy::JoinPolicy {
        mode: rtk_proto::JoinMode::RequestToJoin,
        confidentiality: Confidentiality::Sealed,
        host_independent_admission: true,
    };
    let make = || {
        Airlock::submit(
            sealed.clone(),
            Discoverability::Unlisted,
            &policy,
            rates(),
            true,
            NOW,
            &rtk_types::OperationalDefaults::default(),
        )
        .unwrap()
    };
    let configured = rtk_types::OperationalDefaults {
        airlock_window: DurationMs::from_secs(30),
        ..Default::default()
    };
    let shorter = Airlock::submit(
        sealed.clone(),
        Discoverability::Unlisted,
        &policy,
        rates(),
        true,
        NOW,
        &configured,
    )
    .unwrap();
    assert!(
        shorter
            .pending(NOW.saturating_add(DurationMs::from_secs(29)))
            .is_ok()
    );
    assert!(
        shorter
            .pending(NOW.saturating_add(DurationMs::from_secs(30)))
            .is_err()
    );
    let arrived = NOW.saturating_add(DurationMs::from_days(3));
    let delayed = Airlock::submit(
        sealed.clone(),
        Discoverability::Unlisted,
        &policy,
        rates(),
        true,
        arrived,
        &rtk_types::OperationalDefaults::default(),
    )
    .unwrap();
    assert!(
        delayed
            .pending(NOW.saturating_add(rtk_types::defaults::AIRLOCK_WINDOW))
            .is_ok()
    );
    assert!(
        delayed
            .pending(arrived.saturating_add(rtk_types::defaults::AIRLOCK_WINDOW))
            .is_err()
    );
    let mut future = seal_request(
        sealed.id,
        space(),
        sealed.requester,
        Zeroizing::new("future request".into()),
        request.key_package_ref,
        ClientClass::Native,
        &key.public_key(),
        NOW.saturating_add(DurationMs::from_millis(1)),
    )
    .unwrap();
    assert!(
        Airlock::submit(
            future.clone(),
            Discoverability::Unlisted,
            &policy,
            rates(),
            true,
            NOW,
            &rtk_types::OperationalDefaults::default()
        )
        .is_ok()
    );
    future.at = NOW.saturating_add(DurationMs::from_mins(1));
    assert!(
        Airlock::submit(
            future.clone(),
            Discoverability::Unlisted,
            &policy,
            rates(),
            true,
            NOW,
            &rtk_types::OperationalDefaults::default()
        )
        .is_ok()
    );
    future.at = future.at.saturating_add(DurationMs::from_millis(1));
    assert!(
        Airlock::submit(
            future,
            Discoverability::Unlisted,
            &policy,
            rates(),
            true,
            NOW,
            &rtk_types::OperationalDefaults::default()
        )
        .is_err()
    );
    let mut declined = make();
    declined.decline();
    let lapsed = make();
    let late = NOW.saturating_add(rtk_types::defaults::AIRLOCK_WINDOW);
    assert_eq!(
        declined.pending(late).unwrap_err().outcome(),
        lapsed.pending(late).unwrap_err().outcome()
    );
    let mut held = make();
    assert!(
        held.approve(&opened, &request, &admission_policy(space()), None, NOW)
            .is_err()
    );
    let context = AdmissionContext::Request {
        request: sealed.id,
        space: space(),
        requester: sealed.requester,
        key: request.certificate.statement.device_key.to_bytes(),
        key_package: request.key_package_ref,
    };
    let proof = ceremony(
        &context,
        CeremonyClass::HostConfidentialJoin,
        &request.committer_device_set,
        &inviter,
    );
    let mut revoked_policy = admission_policy(space());
    revoked_policy.invite_holders.clear();
    assert_eq!(
        held.approve(&opened, &request, &revoked_policy, Some(&proof), NOW)
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );
    assert_eq!(held.state(NOW), AirlockState::Pending);
    let mut contradicted = held.clone();
    assert_eq!(
        contradicted
            .validate_commit(&request, &revoked_policy, NOW)
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    assert_eq!(contradicted.state(NOW), AirlockState::Contradicted);
    held.approve(
        &opened,
        &request,
        &admission_policy(space()),
        Some(&proof),
        NOW,
    )
    .unwrap();
    assert_eq!(held.state(NOW), AirlockState::Admitted);
    let mut bad = request.clone();
    bad.join_consent = None;
    assert!(
        held.validate_commit(&bad, &admission_policy(space()), NOW)
            .is_err()
    );
    assert_eq!(held.state(NOW), AirlockState::Contradicted);
    for denial in 0..4 {
        let mut rates = rates();
        let mut policy = policy.clone();
        let mut visibility = Discoverability::Listed;
        let mut probation = true;
        match denial {
            0 => rates.org = false,
            1 => policy.mode = rtk_proto::JoinMode::InviteOnly,
            2 => visibility = Discoverability::Private,
            _ => probation = false,
        };
        assert_eq!(
            Airlock::submit(
                sealed.clone(),
                visibility,
                &policy,
                rates,
                probation,
                NOW,
                &rtk_types::OperationalDefaults::default()
            )
            .err()
            .unwrap()
            .outcome(),
            Outcome::NotAdmitted
        );
    }
    let old = key.public_key();
    key.rotate(
        [creator(), PrincipalId::from_bytes([9; 16])]
            .into_iter()
            .collect(),
        &mut rng,
    )
    .unwrap();
    assert_ne!(key.public_key(), old);
    assert!(key.open(creator(), &sealed).is_err());
    use rtk_crypto::KeyStore;
    let persisted = rtk_crypto::MemoryKeyStore::new();
    persisted
        .put_agreement_key("admission", key.key_for_store())
        .unwrap();
    let restored = AdmissionKey::new(
        persisted.agreement_key("admission").unwrap().unwrap(),
        [creator()].into_iter().collect(),
    )
    .unwrap();
    assert_eq!(restored.public_key(), key.public_key());
}

#[test]
fn tickets_require_identity_ceremony_and_exact_projection_target() {
    for projection in [false, true] {
        let target = if projection {
            SpaceId::from_bytes([44; 16])
        } else {
            space()
        };
        let (request, fresh, inviter) = candidate(target);
        let mut s = spec(12, LinkLevel::L1, LinkVerb::JoinGuest);
        s.approve_on_redeem = true;
        if projection {
            s.join_target = Some(JoinTarget::Projection {
                space: target,
                thread: ThreadId::from_bytes([2; 16]),
                manifest_digest: [7; 32],
            });
        }
        let plan = machine::prepare(s.clone(), &authority_for(&s), NOW, &registry()).unwrap();
        let d = plan.declaration();
        let redemption = ticket::Redemption::sign(
            d.link,
            request.certificate.statement.principal,
            request.certificate.statement.device,
            Some(request.key_package_ref),
            NOW,
            &fresh,
            &mut SeededRng::from_u64(712),
        )
        .unwrap();
        ticket::Redemption::verify(&redemption).unwrap();
        assert_ne!(redemption.statement.holder(), fresh.verifying_key());
        let mut altered = redemption.statement.clone();
        altered.link = id(75);
        assert!(ticket::Redemption::verify(&Signed::sign(altered, &fresh).unwrap()).is_err());
        let ordinary = request.clone();
        let request = answering(&request, d, &redemption.statement, &fresh);
        assert!(
            ticket::approve_join(
                d,
                &redemption,
                &request,
                &admission_policy(target),
                None,
                projection.then_some([7; 32]),
                NOW
            )
            .is_err()
        );
        let ceremony = ceremony(
            &redemption.statement.context(d),
            CeremonyClass::ApproveOnRedeem,
            &request.committer_device_set,
            &inviter,
        );
        let grant = ticket::approve_join(
            d,
            &redemption,
            &request,
            &admission_policy(target),
            Some(&ceremony),
            projection.then_some([7; 32]),
            NOW,
        )
        .unwrap();
        // A consent to an ordinary invitation, or to another redemption, is none to this one.
        let mut elsewhere = redemption.statement.clone();
        elsewhere.link = id(99);
        for other in [ordinary, answering(&request, d, &elsewhere, &fresh)] {
            let refused = ticket::approve_join(
                d,
                &redemption,
                &other,
                &admission_policy(target),
                Some(&ceremony),
                projection.then_some([7; 32]),
                NOW,
            );
            assert_eq!(refused.err().unwrap().outcome(), Outcome::NotAdmitted);
        }
        assert_eq!(grant.space, target);
        assert!(!grant.host_satisfiable_admission);
        assert_eq!(grant.guest_rights(), rtk_policy::guest_rights());
        assert!(grant.consent().is_some());
        let mut revoked_policy = admission_policy(target);
        revoked_policy.invite_holders.clear();
        assert_eq!(
            ticket::approve_join(
                d,
                &redemption,
                &request,
                &revoked_policy,
                Some(&ceremony),
                projection.then_some([7; 32]),
                NOW
            )
            .err()
            .unwrap()
            .outcome(),
            Outcome::NotAdmitted
        );
        assert!(matches!(
            ticket::validate_join_commit(&request, &revoked_policy, NOW),
            ticket::CommitValidation::Contradicted
        ));
        for bad_case in 0..5 {
            let mut bad = request.clone();
            match bad_case {
                0 => bad.join_consent = None,
                1 => bad.kt.head_at = Timestamp::UNIX_EPOCH,
                2 => bad.certificate.signature = rtk_crypto::Signature::from_bytes(&[0; 64]),
                3 => bad.lock = MembershipLock::Solo(creator()),
                _ => bad.key_package_ref = KeyPackageRef([99; 32]),
            };
            assert!(
                ticket::approve_join(
                    d,
                    &redemption,
                    &bad,
                    &admission_policy(target),
                    Some(&ceremony),
                    projection.then_some([7; 32]),
                    NOW
                )
                .is_err()
            );
        }
        if projection {
            assert!(
                ticket::approve_join(
                    d,
                    &redemption,
                    &request,
                    &admission_policy(target),
                    Some(&ceremony),
                    Some([8; 32]),
                    NOW
                )
                .is_err()
            );
        }
    }
}

#[test]
fn exact_handles_display_org_rate_limit_and_hide_reserved() {
    let mut rng = SeededRng::from_u64(6);
    let key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let org = OrgId::from_bytes([1; 16]);
    let mut root = OrgRoot::new(org, key.verifying_key());
    root.pin_namespace(
        &Signed::sign(
            OrgNamespace {
                org,
                domain: "org.example".into(),
                root_generation: 0,
            },
            &key,
        )
        .unwrap(),
    )
    .unwrap();
    let mut ns = HandleNamespace::new("org.example", &root).unwrap();
    ns.issue("alice@org.example", creator()).unwrap();
    ns.reserve("reserved@org.example").unwrap();
    let resolved = resolve_handle(&ns, "ALICE@org.example", rates(), NOW).unwrap();
    assert_eq!(resolved.display, "alice@org.example");
    assert_eq!(resolved.principal, creator());
    for name in [
        "reserved@org.example",
        "unissued@org.example",
        "ali*@org.example",
        "alice@other.example",
    ] {
        assert_eq!(
            resolve_handle(&ns, name, rates(), NOW)
                .unwrap_err()
                .outcome(),
            Outcome::NotFound
        );
    }
    let mut limit = rates();
    limit.caller = false;
    assert_eq!(
        resolve_handle(&ns, "alice@org.example", limit, NOW)
            .unwrap_err()
            .outcome(),
        Outcome::Overloaded
    );
    ns.retire("alice@org.example").unwrap();
    assert_eq!(
        resolve_handle(&ns, "alice@org.example", rates(), NOW)
            .unwrap_err()
            .outcome(),
        Outcome::HandleRetired
    );
    ns.publish_forward(
        "alice@org.example",
        creator(),
        NOW,
        DurationMs::from_days(1),
    )
    .unwrap();
    assert_eq!(
        resolve_handle(&ns, "alice@org.example", rates(), NOW)
            .unwrap_err()
            .outcome(),
        Outcome::HandleRetired
    );
}

#[test]
fn a_secret_deposit_names_a_depositor_that_signed_it_and_only_its_custodian_opens_it() {
    for secret in [false, true] {
        let mut s = spec(19, LinkLevel::L1, LinkVerb::Post);
        s.receiver.as_mut().unwrap().secret = secret;
        let plan = machine::prepare(s, &authority(), NOW, &registry()).unwrap();
        let d = plan.declaration();
        let ciphertext = age::encrypt(&drop_identity().to_public(), b"content").unwrap();
        assert!(Deposit::from_age(d, (!secret).then_some(creator()), ciphertext.clone()).is_err());
        let deposit = Deposit::from_age(d, secret.then_some(creator()), ciphertext).unwrap();
        let accepted = acceptance(&deposit).statement;
        assert_eq!(accepted.trust_floor, "external");
        assert!(accepted.poster.starts_with("link:"));
        assert_eq!(accepted.importer, secret.then_some(creator()));
        assert_eq!(
            accepted.origin,
            secret.then_some(rtk_proto::IngestOrigin::Import)
        );
        assert_eq!(deposit.open_external(d, &drop_identity()).is_err(), secret);
        let someone_else = rtk_proto::DeviceCertificate {
            principal: PrincipalId::from_bytes([99; 16]),
            ..certificate()
        };
        assert!(deposit.authorize(&someone_else, &signer()).is_err());
        assert!(DepositAcceptance::of(&deposit, &someone_else).is_err());
    }
}

struct Notes(Mutex<Vec<(PrincipalId, Vec<u8>)>>, SnapshotSource);
impl paste::PasteNotes for Notes {
    async fn store_note(
        &self,
        owner: PrincipalId,
        content: Zeroizing<Vec<u8>>,
    ) -> Result<SnapshotSource> {
        self.0.lock().unwrap().push((owner, content.to_vec()));
        Ok(self.1.clone())
    }
}
#[tokio::test]
async fn paste_stores_attributed_note_and_ledgers_before_exposing_url() {
    let mut note = source(1);
    note.burn_at = Some(NOW.saturating_add(DurationMs::from_hours(2)));
    let notes = Notes(Mutex::new(vec![]), note);
    let mut s = spec(30, LinkLevel::L1, LinkVerb::View);
    s.mode = Some(RetrievalMode::Once);
    let fragment =
        urls::Fragment::generate(rtk_net::Origin::parse("https://broker.example").unwrap());
    let mut auth = authority();
    auth.approved_scope = None;
    auth.confirmed_scope = None;
    assert!(
        paste::prepare(
            &notes,
            s.clone(),
            &auth,
            Zeroizing::new(b"blocked".to_vec()),
            None,
            urls::Fragment::generate(rtk_net::Origin::parse("https://broker.example").unwrap()),
            signer(),
            &pool(),
            NOW,
            rates(),
            &rtk_policy::OperationRegistry::default(),
            &rtk_types::OperationalDefaults::default()
        )
        .await
        .is_err()
    );
    assert!(notes.0.lock().unwrap().is_empty());
    let draft = paste::prepare(
        &notes,
        s,
        &auth,
        Zeroizing::new(b"note to self".to_vec()),
        None,
        fragment,
        signer(),
        &pool(),
        NOW,
        rates(),
        &registry(),
        &rtk_types::OperationalDefaults::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        notes.0.lock().unwrap()[0],
        (creator(), b"note to self".to_vec())
    );
    let ledger = ledger_for(&draft.plan, 30);
    assert_eq!(
        ledger
            .entry(draft.plan.declaration().ledger)
            .unwrap()
            .intent()
            .path,
        rtk_proto::DisclosurePath::Link(LinkLevel::L1)
    );
    let paste = draft.finish(&ledger, &effect_key(), NOW).unwrap();
    assert!(paste.url.contains('#'));
    assert_eq!(paste.row.declaration().mode, RetrievalMode::Once);
    assert_eq!(paste.message, source(1).message);
    assert_eq!(
        paste.row.declaration().expiry,
        NOW.saturating_add(DurationMs::from_hours(2))
    );
    assert!(
        paste
            .row
            .declaration()
            .audience()
            .contains("not MLS protected")
    );
}

proptest::proptest! {
    #[test]
    fn hostile_ticket_and_airlock_inputs_are_bounded(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2048)) {
        let s=String::from_utf8_lossy(&bytes);
        let _=ticket::TicketCredential::parse(&s);
        let _=rtk_codec::from_slice::<SealedJoinRequest>(&bytes);
        let _=rtk_codec::from_slice::<rtk_proto::Signed<ticket::Redemption>>(&bytes);
        let _=rtk_codec::from_slice::<Deposit>(&bytes);
        let _=rtk_codec::from_slice::<Declaration>(&bytes);
        let _=rtk_codec::from_slice::<LinkRecord>(&bytes);
    }
}

#[tokio::test]
async fn ticket_reservation_is_bound_once_and_enrollment_is_probationary() {
    use rtk_links::serving::*;
    use rtk_store::{JournalStore, PrimaryStore};
    let primary = rtk_store::SqlitePrimaryStore::in_memory().unwrap();
    let journal = rtk_store::SqliteJournalStore::in_memory().unwrap();
    let broker_key = SigningKey::generate(&mut SeededRng::from_u64(4), KeyClass::Broker);
    let lease =
        rtk_store::SequencerLease::new(Generation(1), rtk_proto::BrokerId::from_bytes([1; 32]));
    let clock = rtk_env::ManualClock::new(NOW);
    primary
        .advance_generation(space(), lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(
            rtk_proto::Scope::Space(space()),
            lease.generation,
            lease.holder,
        )
        .await
        .unwrap();
    let store = LinkStore {
        primary: &primary,
        authority: &journal,
        space: space(),
        lease,
        restore: &rtk_store::RestoreDecision::Serve,
        clock: &clock,
        apply: apply_authority::<
            <rtk_store::SqlitePrimaryStore as rtk_store::JournalApplier>::ApplyTxn,
        >,
    };
    let broker = BrokerSigner {
        id: lease.holder,
        key: &broker_key,
        compute: pool(),
    };
    let (request, key, _) = candidate(space());
    let compute = &pool();
    let mut rng = SeededRng::from_u64(5);
    for (n, verb) in [(60, LinkVerb::JoinGuest), (61, LinkVerb::Enroll)] {
        let s = spec(n, LinkLevel::L2, verb);
        let (link, _) = activate(s);
        let declaration = link.declaration().clone();
        let fragment =
            urls::Fragment::generate(rtk_net::Origin::parse("https://broker.example").unwrap());
        let passphrase = rtk_crypto::Passphrase::new("local ticket factor".into());
        let sealed = ticket::seal_box(
            &declaration,
            &fragment,
            Some((
                &passphrase,
                rtk_crypto::Argon2Params {
                    memory_kib: 65536,
                    ..Default::default()
                },
            )),
            linkbox::Provenance {
                link: id(n),
                creator: creator(),
                device: device(),
                created_at: NOW,
                source_label: ConfidentialityLabel::Sealed,
                level: LinkLevel::L2,
                view_kind: None,
                content_digest: [0; 32],
            },
            b"admission instructions",
            &signer(),
            &mut rng,
        )
        .unwrap();
        let row = NewLink::ticket(link, sealed).unwrap();
        store.create(row, vec![1]).await.unwrap();
        let fetched = store
            .serve(
                ServeRequest {
                    link: id(n),
                    method: Method::Post,

                    authorization: None,
                    gateway: None,

                    ip: IpClass::Public,
                },
                ready_facts(&facts()),
                &broker,
            )
            .await
            .unwrap();
        assert_eq!(fetched.status(), 200);
        assert_eq!(store.inspect(id(n)).await.unwrap().redemptions(), 0);
        assert!(
            ticket::open_box(
                fetched.body(),
                &fragment,
                None,
                &request.committer_certificate.statement,
                id(n)
            )
            .is_err()
        );
        let opened = ticket::open_box(
            fetched.body(),
            &fragment,
            Some(&passphrase),
            &request.committer_certificate.statement,
            id(n),
        )
        .unwrap();
        let credential = opened.credential;
        assert!(
            !fragment
                .expose_fragment()
                .contains(credential.expose_for_redemption().as_str())
        );
        assert_eq!(opened.content.as_slice(), b"admission instructions");
        let proof = ticket::Redemption::sign(
            id(n),
            request.certificate.statement.principal,
            request.certificate.statement.device,
            (verb == LinkVerb::JoinGuest).then_some(request.key_package_ref),
            NOW,
            &key,
            &mut rng,
        )
        .unwrap();
        let claim = b"presentation".to_vec();
        if verb == LinkVerb::JoinGuest {
            let issuer = broker_key.verifying_key();
            let secret = X25519Secret::generate(&mut rng);
            let route = tickets::TicketRoute {
                issuer: OrgId::from_bytes([32; 16]),
                broker: rtk_proto::BrokerId::from_key(&issuer),
                nonce: [8; 32],
            };
            let answer = Signed::sign(
                tickets::TicketKey {
                    route,
                    key: secret.public_key(),
                },
                &broker_key,
            )
            .unwrap();
            let submission =
                tickets::TicketSubmission::new(&credential, proof.clone(), claim.clone(), &mut rng)
                    .unwrap();
            let mut relay =
                tickets::TicketRelay::seal(route, &issuer, &answer, &submission).unwrap();
            assert!(relay.open(&X25519Secret::generate(&mut rng)).is_err());
            assert_eq!(relay.open(&secret).unwrap().claim, claim);
            relay.route.nonce[0] ^= 1;
            assert!(relay.open(&secret).is_err());
            assert!(
                tickets::TicketRelay::seal(relay.route, &issuer, &answer, &submission).is_err()
            );
        }
        let reserve = |credential: &ticket::TicketCredential,
                       redemption: &Signed<ticket::Redemption>,
                       claim: &Vec<u8>| {
            store.reserve_ticket(
                tickets::TicketSubmission::new(
                    credential,
                    redemption.clone(),
                    claim.clone(),
                    &mut SeededRng::from_u64(76),
                )
                .unwrap(),
                IpClass::Public,
                ready_facts(&facts()),
                compute,
            )
        };
        let wrong = ticket::TicketCredential::issue(&declaration, &mut rng).unwrap();
        assert!(reserve(&wrong, &proof, &claim).await.is_err());
        // A join names the KeyPackage it joins with, and an enrollment presents its ticket.
        let mut incomplete = proof.statement.clone();
        incomplete.key_package = match verb {
            LinkVerb::JoinGuest => None,
            _ => Some(request.key_package_ref),
        };
        let incomplete = Signed::sign(incomplete, &key).unwrap();
        assert!(reserve(&credential, &incomplete, &claim).await.is_err());
        // Two people redeem one ticket: the first holds it, the second is told nothing.
        let other_key = SigningKey::generate(&mut rng, KeyClass::Device);
        let other = ticket::Redemption::sign(
            id(n),
            PrincipalId::from_bytes([50; 16]),
            DeviceId::from_bytes([51; 16]),
            proof.statement.key_package.map(|_| KeyPackageRef([52; 32])),
            NOW,
            &other_key,
            &mut rng,
        )
        .unwrap();
        // A valid device signature cannot rebind somebody else's sealed presentation.
        let mut switched =
            tickets::TicketSubmission::new(&credential, proof.clone(), claim.clone(), &mut rng)
                .unwrap();
        switched.redemption = other.clone();
        assert!(
            store
                .reserve_ticket(switched, IpClass::Public, ready_facts(&facts()), compute)
                .await
                .is_err()
        );
        assert!(reserved(reserve(&credential, &other, &claim).await));
        assert_eq!(
            reserve(&credential, &proof, &claim)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotFound
        );
        // The creator refuses the first one: the ticket is free, but not for that device.
        assert_eq!(
            store.waiting_tickets(device(), None).await.unwrap()[0].redemption,
            other
        );
        // One nobody decided about is let go: the use is free, and the device may come again. To a
        // join it comes with another KeyPackage.
        let mut refuse = tickets::TicketRefuse {
            bar: false,
            space: space(),
            redemption: other.statement.clone(),
            turn: 0,
        };
        assert!(
            store
                .refuse_ticket(&refuse, DeviceId::from_bytes([99; 16]))
                .await
                .is_err()
        );
        store.refuse_ticket(&refuse, device()).await.unwrap();
        let again = reserve(&credential, &other, &claim).await;
        assert_eq!(reserved(again), verb == LinkVerb::Enroll);
        refuse.bar = true;
        store.refuse_ticket(&refuse, device()).await.unwrap();
        store.refuse_ticket(&refuse, device()).await.unwrap();
        assert!(reserve(&credential, &other, &claim).await.is_err());
        // A lost answer is fetched again with the same bytes.
        for _ in 0..2 {
            assert!(reserved(reserve(&credential, &proof, &claim).await));
        }
        let waiting = store.waiting_tickets(device(), None).await.unwrap();
        assert_eq!(waiting.len(), 1);
        assert_eq!(
            (&waiting[0].redemption, &waiting[0].claim),
            (&proof, &claim)
        );
        assert!(
            store
                .waiting_tickets(DeviceId::from_bytes([99; 16]), None)
                .await
                .unwrap()
                .is_empty()
        );
        let grant = if verb == LinkVerb::JoinGuest {
            let mut request = answering(&request, &declaration, &proof.statement, &key);
            request.label = ConfidentialityLabel::Sealed;
            let grant = ticket::approve_join(
                &declaration,
                &proof,
                &request,
                &admission_policy(space()),
                None,
                None,
                NOW,
            )
            .unwrap();
            assert!(grant.host_satisfiable_admission);
            grant
        } else {
            let org = declaration.enrollment_org.unwrap();
            let (mut ticket, token) = EnrollmentTicket::issue_default(
                TicketIssuer::Org(org),
                org,
                None,
                EnrollmentMode::HumanFirstDevice,
                NOW,
                &mut rng,
            )
            .unwrap();
            let enrollment_proof =
                EnrollmentProof::sign(&ticket, &token, proof.statement.device, &key).unwrap();
            let claim = ticket.redeem(&token, &enrollment_proof, NOW).unwrap();
            let authority_key = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
            let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
            let root = rtk_identity::OrgRoot::new(org, root_key.verifying_key());
            let authority_cert = rtk_identity::IdentityAuthorityKeyCertificate::sign(
                org,
                authority_key.verifying_key(),
                NOW,
                declaration.expiry,
                &root_key,
            )
            .unwrap();
            let mut decision = ticket::EnrollmentAuthorization {
                link: declaration.link,
                org,
                principal: proof.statement.principal,
                device: claim.device,
                device_key: claim.device_key,
                mode: claim.mode,
                device_code_required: false,
                device_code_approved: false,
                approver: creator(),
                issued_at: NOW,
                expiry: declaration.expiry,
            };
            let denied = Signed::sign(decision.clone(), &authority_key).unwrap();
            assert!(
                ticket::EnrollmentApproval::verify(&denied, &authority_cert, &root, NOW).is_err()
            );
            decision.device_code_approved = true;
            for lead in [1, 60_000, 60_001] {
                let mut remote = decision.clone();
                remote.issued_at = NOW.saturating_add(DurationMs::from_millis(lead));
                remote.expiry = NOW.saturating_add(DurationMs::from_mins(2));
                let signed = Signed::sign(remote.clone(), &authority_key).unwrap();
                let verified =
                    ticket::EnrollmentApproval::verify(&signed, &authority_cert, &root, NOW);
                assert_eq!(verified.is_ok(), lead <= 60_000);
                // Verify at the authority's time to independently exercise the action-time gate.
                let verified = ticket::EnrollmentApproval::verify(
                    &signed,
                    &authority_cert,
                    &root,
                    remote.issued_at,
                )
                .unwrap();
                assert_eq!(
                    ticket::approve_enrollment(
                        &declaration,
                        &proof.statement,
                        &verified,
                        None,
                        NOW
                    )
                    .is_ok(),
                    lead <= 60_000
                );
                assert!(
                    ticket::EnrollmentApproval::verify(
                        &signed,
                        &authority_cert,
                        &root,
                        remote.expiry
                    )
                    .is_err()
                );
                assert!(
                    ticket::approve_enrollment(
                        &declaration,
                        &proof.statement,
                        &verified,
                        None,
                        remote.expiry
                    )
                    .is_err()
                );
            }
            let mut empty_window = decision.clone();
            empty_window.issued_at = NOW.saturating_add(DurationMs::from_millis(1));
            empty_window.expiry = empty_window.issued_at;
            assert!(
                ticket::EnrollmentApproval::verify(
                    &Signed::sign(empty_window, &authority_key).unwrap(),
                    &authority_cert,
                    &root,
                    NOW
                )
                .is_err()
            );
            let signed = Signed::sign(decision, &authority_key).unwrap();
            let rogue_root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
            let uncertified = rtk_identity::IdentityAuthorityKeyCertificate::sign(
                org,
                authority_key.verifying_key(),
                NOW,
                declaration.expiry,
                &rogue_root,
            )
            .unwrap();
            assert!(ticket::EnrollmentApproval::verify(&signed, &uncertified, &root, NOW).is_err());
            let mut tampered = signed.clone();
            tampered.statement.device = device();
            assert!(
                ticket::EnrollmentApproval::verify(&tampered, &authority_cert, &root, NOW).is_err()
            );
            let decision =
                ticket::EnrollmentApproval::verify(&signed, &authority_cert, &root, NOW).unwrap();
            let grant =
                ticket::approve_enrollment(&declaration, &proof.statement, &decision, None, NOW)
                    .unwrap();
            assert!(grant.probationary);
            grant
        };
        let consume = grant.consumption_request(device(), 0, &signer()).unwrap();
        let reply = (verb == LinkVerb::Enroll).then(|| b"approval".to_vec());
        let finish = |consume: Signed<wire::ConsumeTicket>, reply: Option<Vec<u8>>| {
            store.consume_ticket(
                tickets::TicketConsume {
                    consume,
                    reply,
                    check_only: false,
                },
                certificate(),
                ready_facts(&facts()),
                &broker,
            )
        };
        let mut foreign = consume.statement.clone();
        foreign.device = request.certificate.statement.device;
        assert!(
            finish(Signed::sign(foreign, &key).unwrap(), reply.clone())
                .await
                .is_err()
        );
        let mut not_pending = consume.statement.clone();
        not_pending.redemption = other.statement.clone();
        assert!(
            finish(Signed::sign(not_pending, &signer()).unwrap(), reply.clone())
                .await
                .is_err()
        );
        let mut wrong_scope = consume.statement.clone();
        wrong_scope.declaration_digest = [99; 32];
        assert!(
            finish(Signed::sign(wrong_scope, &signer()).unwrap(), reply.clone())
                .await
                .is_err()
        );
        // What the space reads at an Add of the KeyPackage that redeemed the ticket.
        let admitted = |device: DeviceId| {
            let (primary, principal) = (&primary, proof.statement.principal);
            let package = tickets::package_key(request.key_package_ref);
            async move {
                let held = primary.read_register(space(), package).await.unwrap();
                let held: tickets::PackageUse = rtk_codec::from_slice(&held.unwrap()).unwrap();
                let row = primary.read_register(space(), held.link_row());
                let link: LinkRecord = rtk_codec::from_slice(&row.await.unwrap().unwrap()).unwrap();
                // The same Add after the link expired is one the members void.
                assert!(
                    held.admits(principal, device, &link, link.declaration().expiry)
                        .map_or(true, |guest| guest.is_none())
                );
                held.admits(principal, device, &link, NOW)
                    .map(Option::<&_>::cloned)
            }
        };
        if verb == LinkVerb::JoinGuest {
            assert_eq!(
                admitted(proof.statement.device)
                    .await
                    .unwrap_err()
                    .outcome(),
                Outcome::NotAdmitted
            );
        }
        let reconcile = || {
            store.consume_ticket(
                tickets::TicketConsume {
                    consume: consume.clone(),
                    reply: None,
                    check_only: true,
                },
                certificate(),
                ready_facts(&facts()),
                &broker,
            )
        };
        assert_eq!(
            reconcile().await.unwrap_err().outcome(),
            Outcome::NotAdmitted
        );
        assert_eq!(store.inspect(id(n)).await.unwrap().redemptions(), 0);
        // The creator's retry of a lost answer is no second redemption.
        for _ in 0..2 {
            finish(consume.clone(), None).await.unwrap();
        }
        if verb == LinkVerb::JoinGuest {
            let guest = admitted(proof.statement.device).await.unwrap().unwrap();
            assert_eq!((guest.link, guest.creator), (id(n), creator()));
            assert_eq!(guest.threads, declaration.guest_threads);
            // The same KeyPackage named by somebody else's redemption says nothing.
            assert_eq!(admitted(device()).await.unwrap(), None);
            use rtk_store::{ApplyTxn, JournalApplier, JournalKind, Scope};
            assert_eq!(store.inspect(id(n)).await.unwrap().redemptions(), 0);
            let bytes = primary
                .read_register(space(), tickets::package_key(request.key_package_ref))
                .await
                .unwrap()
                .unwrap();
            let held: tickets::PackageUse = rtk_codec::from_slice(&bytes).unwrap();
            let approved = held.approved().unwrap();
            let mut tx = primary
                .begin_apply(JournalKind::Authority, Scope::Space(space()), Some(lease))
                .await
                .unwrap();
            approved.validate(&mut tx, NOW).await.unwrap();
            approved.apply(&mut tx).await.unwrap();
            tx.commit().await.unwrap();
            assert!(admitted(proof.statement.device).await.is_err());
        }
        let row = store.inspect(id(n)).await.unwrap();
        assert_eq!((row.state(NOW), row.redemptions()), (State::Consumed, 1));
        reconcile().await.unwrap();
        // What was enrolled follows the consumption, once, and from the creator's device alone.
        let answer = |reply: &[u8], from| {
            let answer = tickets::TicketReply {
                space: space(),
                redemption: proof.statement.clone(),
                reply: reply.to_vec(),
            };
            store.answer_ticket(answer, from)
        };
        assert!(
            answer(b"other", DeviceId::from_bytes([99; 16]))
                .await
                .is_err()
        );
        let first = answer(b"approval", device()).await;
        assert_eq!(first.is_ok(), verb == LinkVerb::Enroll);
        if verb == LinkVerb::Enroll {
            assert_eq!(
                reconcile().await.unwrap_err().outcome(),
                Outcome::NotAdmitted
            );
        }
        assert_eq!(answer(b"late", device()).await.is_ok(), first.is_ok());
        assert!(
            store
                .waiting_tickets(device(), None)
                .await
                .unwrap()
                .is_empty()
        );
        // Only the redeemer's own bytes are answered now, and with what the creator left for it.
        assert_eq!(
            reserve(&credential, &proof, &claim).await.unwrap().answer,
            tickets::TicketAnswer::Consumed { reply }
        );
        assert!(reserve(&credential, &other, &claim).await.is_err());
        let replayed = Signed {
            statement: proof.statement.clone(),
            signature: other.signature,
        };
        assert!(reserve(&credential, &replayed, &claim).await.is_err());
    }

    // A link for many: every redeemer reaches the creator, though its human answered none of the
    // earlier ones, and the link holds exactly as many as it says.
    let mut many = spec(62, LinkLevel::L1, LinkVerb::JoinGuest);
    (many.mode, many.uses) = (Some(RetrievalMode::Repeatable), Some(20));
    let (link, _) = activate(many);
    let declaration = link.declaration().clone();
    let sealed = ticket::seal_box(
        &declaration,
        &urls::Fragment::generate(rtk_net::Origin::parse("https://broker.example").unwrap()),
        None,
        linkbox::Provenance {
            link: id(62),
            creator: creator(),
            device: device(),
            created_at: NOW,
            source_label: ConfidentialityLabel::Sealed,
            level: LinkLevel::L1,
            view_kind: None,
            content_digest: [0; 32],
        },
        b"",
        &signer(),
        &mut SeededRng::from_u64(MANY),
    )
    .unwrap();
    store
        .create(NewLink::ticket(link, sealed).unwrap(), vec![1])
        .await
        .unwrap();
    // The box holds the first bytes of that stream, so the test holds the credential too.
    let credential =
        ticket::TicketCredential::issue(&declaration, &mut SeededRng::from_u64(MANY)).unwrap();
    let mut redeemed = BTreeSet::new();
    for n in 100..121u8 {
        let key = SigningKey::generate(&mut rng, KeyClass::Device);
        let redemption = ticket::Redemption::sign(
            id(62),
            PrincipalId::from_bytes([n; 16]),
            DeviceId::from_bytes([n; 16]),
            Some(KeyPackageRef([n; 32])),
            NOW,
            &key,
            &mut rng,
        )
        .unwrap();
        let answer = store
            .reserve_ticket(
                tickets::TicketSubmission::new(
                    &credential,
                    redemption.clone(),
                    Vec::new(),
                    &mut rng,
                )
                .unwrap(),
                IpClass::Public,
                ready_facts(&facts()),
                compute,
            )
            .await;
        assert_eq!(answer.is_ok(), n < 120, "redeemer {n}");
        if answer.is_ok() {
            redeemed.insert(redemption.statement.exchange().unwrap());
        }
    }
    let (mut seen, mut after) = (BTreeSet::new(), None);
    loop {
        let page = store.waiting_tickets(device(), after).await.unwrap();
        let Some(last) = page.last() else { break };
        after = Some(last.redemption.statement.exchange().unwrap());
        seen.extend(
            page.iter()
                .map(|task| task.redemption.statement.exchange().unwrap()),
        );
    }
    assert_eq!(seen, redeemed);
}
/// The seed of the box a link for many redeemers is sealed with.
const MANY: u64 = 62;
