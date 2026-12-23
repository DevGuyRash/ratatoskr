mod common;
use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey, X25519Secret};
use rtk_identity::*;
use rtk_links::{admission::*, discovery::*, dropbox::*, machine::*, ticket, *};
use rtk_proto::{
    Admitter, CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, JoinConsent,
    KeyPackageRef, Proposal, Signed, rendered_digest,
};
use rtk_types::*;
use std::sync::Mutex;
use zeroize::Zeroizing;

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
    for lead in [1, 60_000, 60_001] {
        let mut remote = c.clone();
        remote.confirmed_at = NOW.saturating_add(DurationMs::from_millis(lead));
        let signed = Signed::sign(remote, key).unwrap();
        assert_eq!(
            verify_ceremony(&p, Some(&signed), devices, context, NOW).is_ok(),
            lead <= 60_000
        );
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
            &fresh,
        )
        .unwrap();
        ticket::Redemption::verify(&redemption).unwrap();
        assert!(
            ticket::approve_join(
                d,
                &redemption.statement,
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
            &redemption.statement,
            &request,
            &admission_policy(target),
            Some(&ceremony),
            projection.then_some([7; 32]),
            NOW,
        )
        .unwrap();
        assert_eq!(grant.space, target);
        assert!(!grant.host_satisfiable_admission);
        assert_eq!(grant.guest_rights(), rtk_policy::guest_rights());
        assert!(grant.consent().is_some());
        let mut revoked_policy = admission_policy(target);
        revoked_policy.invite_holders.clear();
        assert_eq!(
            ticket::approve_join(
                d,
                &redemption.statement,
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
                    &redemption.statement,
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
                    &redemption.statement,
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
fn dropbox_screening_authenticates_importer_and_binds_the_actual_mls_message() {
    for secret in [false, true] {
        let mut s = spec(19, LinkLevel::L1, LinkVerb::Post);
        s.receiver.as_mut().unwrap().secret = secret;
        let plan = machine::prepare(s, &authority(), NOW, &registry()).unwrap();
        let d = plan.declaration();
        let ciphertext =
            age::encrypt(&drop_identity().to_public(), b"{\"operation\":\"act\"}").unwrap();
        assert!(Deposit::from_age(d, (!secret).then_some(creator()), ciphertext.clone()).is_err());
        let deposit = Deposit::from_age(d, secret.then_some(creator()), ciphertext).unwrap();
        let (screened, receiver) = screened_deposit(d, &deposit);
        screened.verify(d, &deposit, &receiver).unwrap();
        assert_eq!(screened.header.statement.wake_requested, WakeLevel::None);
        assert_eq!(screened.header.statement.op_class, OpClass::Inform);
        assert_eq!(screened.receipt.statement.trust_floor, "external");
        assert_eq!(
            screened.header.statement.kind,
            if secret { Kind::Secret } else { Kind::External }
        );
        assert!(screened.receipt.statement.poster.starts_with("link:"));
        let mut substituted = screened.clone();
        substituted.ciphertext.push(1);
        assert!(substituted.verify(d, &deposit, &receiver).is_err());
        // A receiver-signed screen still cannot introduce wake authority. Re-sign both
        // layers so the independent wake guard is the only reason for refusal.
        let world = mls::World::new();
        let device = world.device_for(201, receiver.principal, KeyCustody::PrincipalHeld);
        let mut wake = screened.clone();
        wake.header.statement.wake_requested = WakeLevel::Normal;
        wake.header = device.signer.sign_statement(wake.header.statement).unwrap();
        wake.receipt.statement.message_digest = rtk_proto::tagged_digest(
            "ratatoskr.dropbox.message/1",
            &(&wake.header, &wake.ciphertext),
        )
        .unwrap();
        wake.receipt = device
            .signer
            .sign_statement(wake.receipt.statement)
            .unwrap();
        assert!(wake.verify(d, &deposit, &receiver).is_err());
        if secret {
            assert_eq!(
                screened.receipt.statement.origin,
                Some(rtk_proto::IngestOrigin::Import)
            );
            assert_eq!(screened.receipt.statement.importer, Some(creator()));
            assert!(deposit.open_external(d, &drop_identity()).is_err());
            let mut wrong_digest = deposit
                .authorize(&certificate(), &signer())
                .unwrap()
                .statement;
            wrong_digest.digest[0] ^= 1;
            let wrong_digest = Signed::sign(wrong_digest, &signer()).unwrap();
            assert!(
                PreparedDeposit::secret(
                    d,
                    &deposit,
                    &wrong_digest,
                    &certificate(),
                    imported_payload(d.expiry),
                    rtk_crypto::FrankingKey::from_bytes([19; 32]),
                    |_| Ok(())
                )
                .is_err()
            );
            let mut auth = deposit.authorize(&certificate(), &signer()).unwrap();
            auth.statement.depositor = PrincipalId::from_bytes([99; 16]);
            assert!(
                rtk_links::dropbox::PreparedDeposit::secret(
                    d,
                    &deposit,
                    &auth,
                    &certificate(),
                    imported_payload(d.expiry),
                    rtk_crypto::FrankingKey::from_bytes([19; 32]),
                    |_| Ok(())
                )
                .is_err()
            );
        } else {
            assert!(
                rtk_links::dropbox::PreparedDeposit::external(
                    d,
                    &deposit,
                    &drop_identity(),
                    rtk_crypto::FrankingKey::from_bytes([19; 32]),
                    NOW,
                    |_| Err(Error::new(Outcome::PolicyDenied, "screen rejected"))
                )
                .is_err()
            );
        }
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
    auth.approval_required = true;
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
        pending_deposits: &Default::default(),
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
    let mut rng = SeededRng::from_u64(5);
    for (n, verb) in [(60, LinkVerb::JoinGuest), (61, LinkVerb::Enroll)] {
        let s = spec(n, LinkLevel::L2, verb);
        let (link, _) = activate(s);
        let declaration = link.declaration().clone();
        let fragment =
            urls::Fragment::generate(rtk_net::Origin::parse("https://broker.example").unwrap());
        let passphrase = rtk_crypto::Passphrase::new("local ticket factor".into());
        let sealed = ticket::seal_box(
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
            Some(request.key_package_ref),
            &key,
        )
        .unwrap();
        let wrong = ticket::TicketCredential::generate(&mut rng);
        assert!(
            store
                .begin_ticket(&proof, &wrong, ready_facts(&facts()), &pool())
                .await
                .is_err()
        );
        if verb == LinkVerb::JoinGuest {
            let no_package = ticket::Redemption::sign(
                proof.statement.link,
                proof.statement.principal,
                proof.statement.device,
                None,
                &key,
            )
            .unwrap();
            assert!(
                store
                    .begin_ticket(&no_package, &credential, ready_facts(&facts()), &pool())
                    .await
                    .is_err()
            );
        }
        let pending = store
            .begin_ticket(&proof, &credential, ready_facts(&facts()), &pool())
            .await
            .unwrap();
        assert!(pending.ciphertext.starts_with(b"age-encryption.org"));
        assert_eq!(
            store
                .begin_ticket(&proof, &credential, ready_facts(&facts()), &pool())
                .await
                .unwrap()
                .redemption,
            pending.redemption
        );
        let grant = if verb == LinkVerb::JoinGuest {
            let mut request = request.clone();
            request.label = ConfidentialityLabel::Sealed;
            let grant = ticket::approve_join(
                &declaration,
                &pending.redemption,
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
                principal: pending.redemption.principal,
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
                        &pending.redemption,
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
                        &pending.redemption,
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
                ticket::approve_enrollment(&declaration, &pending.redemption, &decision, None, NOW)
                    .unwrap();
            assert!(grant.probationary);
            grant
        };
        let consume = grant.consumption_request(device(), &signer()).unwrap();
        let mut foreign = consume.statement.clone();
        foreign.device = request.certificate.statement.device;
        assert!(
            store
                .finish_ticket(
                    Signed::sign(foreign, &key).unwrap(),
                    request.certificate.statement.clone(),
                    IpClass::Public,
                    ready_facts(&facts()),
                    &broker
                )
                .await
                .is_err()
        );
        let mut not_pending = consume.statement.clone();
        not_pending.redemption.device = DeviceId::from_bytes([99; 16]);
        assert!(
            store
                .finish_ticket(
                    Signed::sign(not_pending, &signer()).unwrap(),
                    certificate(),
                    IpClass::Public,
                    ready_facts(&facts()),
                    &broker
                )
                .await
                .is_err()
        );
        let mut wrong_scope = consume.statement.clone();
        wrong_scope.declaration_digest = [99; 32];
        assert!(
            store
                .finish_ticket(
                    Signed::sign(wrong_scope, &signer()).unwrap(),
                    certificate(),
                    IpClass::Public,
                    ready_facts(&facts()),
                    &broker
                )
                .await
                .is_err()
        );
        let wire = rtk_codec::to_vec(&consume).unwrap();
        let decoded = rtk_codec::from_slice(&wire).unwrap();
        store
            .finish_ticket(
                decoded,
                rtk_proto::DeviceCertificate {
                    principal: creator(),
                    device: device(),
                    device_key: signer().verifying_key(),
                    client_class: ClientClass::Native,
                    key_custody: KeyCustody::PrincipalHeld,
                    admitted_by: rtk_proto::Admitter::Device(device()),
                    issued_at: NOW,
                },
                IpClass::Public,
                ready_facts(&facts()),
                &broker,
            )
            .await
            .unwrap();
        assert_eq!(
            store.inspect(id(n)).await.unwrap().state(NOW),
            State::Consumed
        );
        assert!(
            store
                .begin_ticket(&proof, &credential, ready_facts(&facts()), &pool())
                .await
                .is_err()
        );
    }
}
