mod common;
use common::mls;
use rtk_identity::{
    AdmissionRequest, AdmissionRight, CommitterAdmission, DeviceSet, EndpointAdmissionPolicy,
    KtAdmissionEvidence, MembershipLock,
};
use rtk_links::{
    LinkLevel, LinkVerb,
    machine::{self, JoinTarget},
    ticket,
};
use rtk_mls::{Group, GroupPolicy, Provider, VerifiedJoinConsent};
use rtk_proto::JoinConsent;
use rtk_types::*;

#[test]
fn guest_link_and_projection_admission_drive_real_mls_and_isolate_groups() {
    for projection in [false, true] {
        let w = mls::World::new();
        let mut alice = w.device(1);
        let mut bob = w.device(2);
        let source = SpaceId::from_bytes([30; 16]);
        let projected = SpaceId::from_bytes([31; 16]);
        let source_group = alice.create(&w, source, GroupPolicy::default());
        let target = if projection { projected } else { source };
        let group = if projection {
            alice.create(&w, projected, GroupPolicy::default())
        } else {
            source_group
        };
        let kp = bob.key_package(&w);
        let mut spec = common::spec(32, LinkLevel::L1, LinkVerb::JoinGuest);
        spec.space = source;
        spec.creator = alice.certificate.principal;
        spec.device = alice.certificate.device;
        if projection {
            spec.join_target = Some(JoinTarget::Projection {
                space: projected,
                thread: ThreadId::from_bytes([7; 16]),
                manifest_digest: [9; 32],
            });
        }
        let plan =
            machine::prepare(spec, &common::authority(), w.now, &common::registry()).unwrap();
        let redemption = bob
            .signer
            .sign_statement(
                ticket::Redemption::new(
                    plan.declaration().link,
                    bob.certificate.principal,
                    bob.certificate.device,
                    Some(kp.reference()),
                    w.now,
                    bob.certificate.device_key,
                    &mut bob.rng,
                )
                .unwrap(),
            )
            .unwrap();
        let signed = bob
            .signer
            .sign_statement(JoinConsent {
                space: target,
                key_package_ref: kp.reference(),
                inviter_principal: alice.certificate.principal,
                expiry: w.now.saturating_add(DurationMs::from_hours(1)),
                redemption: Some(
                    ticket::consent_digest(plan.declaration(), &redemption.statement).unwrap(),
                ),
            })
            .unwrap();
        let consent = VerifiedJoinConsent::verify(
            signed.clone(),
            &kp,
            target,
            alice.certificate.principal,
            &w.validation(),
        )
        .unwrap();
        let identity_consent = rtk_identity::VerifiedJoinConsent::verify(
            &signed,
            &bob.certificate,
            target,
            kp.reference(),
            alice.certificate.principal,
            w.now,
        )
        .unwrap();
        let certs = w.certificates.borrow();
        let bob_cert = certs[&bob.certificate.device].clone();
        let alice_cert = certs[&alice.certificate.device].clone();
        drop(certs);
        let request = AdmissionRequest {
            certificate: bob_cert.clone(),
            certificate_signer: bob.certificate.device_key,
            device_set: DeviceSet::from_initial(bob_cert, &bob.certificate.device_key, None)
                .unwrap(),
            kt: KtAdmissionEvidence {
                device: bob.certificate.device,
                device_key: bob.certificate.device_key,
                head_at: w.now,
                witness_operators: vec!["a".into(), "b".into()],
                host_operator: None,
                identity_authority_operator: None,
            },
            kt_max_staleness: DurationMs::from_hours(1),
            witness_k: 2,
            committer: alice
                .signer
                .sign_statement(CommitterAdmission {
                    space: target,
                    candidate_principal: bob.certificate.principal,
                    committer_principal: alice.certificate.principal,
                    committer: alice.certificate.device,
                    right: AdmissionRight::Invite,
                    key_package_ref: kp.reference(),
                    policy_generation: 0,
                })
                .unwrap(),
            policy_generation: 0,
            committer_device_set: DeviceSet::from_initial(
                alice_cert.clone(),
                &alice.certificate.device_key,
                None,
            )
            .unwrap(),
            committer_certificate: alice_cert,
            committer_device_key: alice.certificate.device_key,
            label: ConfidentialityLabel::Sealed,
            lock: MembershipLock::None,
            space: target,
            key_package_ref: kp.reference(),
            inviter_principal: alice.certificate.principal,
            join_consent: Some(identity_consent),
            sequenced_at: w.now,
        };
        let policy = EndpointAdmissionPolicy {
            space: target,
            generation: 0,
            members: [(alice.certificate.device, alice.certificate.principal)].into(),
            invite_holders: [alice.certificate.principal].into(),
            admit_holders: Default::default(),
            approved_joins: Default::default(),
            auto_admit: Default::default(),
        };
        ticket::Redemption::verify(&redemption).unwrap();
        let grant = ticket::approve_join(
            plan.declaration(),
            &redemption,
            &request,
            &policy,
            None,
            projection.then_some([9; 32]),
            w.now,
        )
        .unwrap();
        assert!(grant.host_satisfiable_admission);
        assert_eq!(grant.space, target);
        assert!(grant.permits_send(ThreadId::from_bytes([7; 16])));
        assert!(!grant.permits_send(ThreadId::from_bytes([8; 16])));
        let admit = || match ticket::validate_join_commit(&request, &policy, w.now) {
            ticket::CommitValidation::Accepted(_) => Ok(()),
            ticket::CommitValidation::Contradicted => {
                Err(rtk_mls::Error::Refused(Outcome::NotAdmitted))
            }
        };
        let header = alice.header(target);
        let tx = alice.store.transaction();
        let provider = Provider::new(&w.crypto, &mut alice.rng, &tx);
        let added = group
            .add_member(
                &provider,
                &alice.signer,
                &header,
                &consent,
                &w.validation(),
                |_| admit(),
            )
            .unwrap();
        group
            .merge_pending(
                &provider,
                &alice.signer,
                std::slice::from_ref(&added.consent),
                &w.validation(),
                |_| admit(),
            )
            .unwrap();
        tx.commit();
        let tx = bob.store.transaction();
        let provider = Provider::new(&w.crypto, &mut bob.rng, &tx);
        Group::join(
            &provider,
            &added.welcome,
            &consent,
            &GroupPolicy::default(),
            &w.validation(),
            |_| admit(),
        )
        .unwrap();
        tx.commit();
        let (header, wire) =
            alice.encrypt(&w, group, b"selected thread content after the join epoch");
        assert_eq!(
            bob.decrypt(&w, group, &header, &wire).plaintext.as_slice(),
            b"selected thread content after the join epoch"
        );
        if projection {
            let (header, other) =
                alice.encrypt(&w, source_group, b"another source thread stays private");
            let provider = Provider::new(&w.crypto, &mut bob.rng, &bob.store);
            assert!(
                source_group
                    .process(&provider, &other, &header, &w.validation())
                    .is_err()
            );
        }
        let mut bad = request.clone();
        bad.join_consent = None;
        assert!(matches!(
            ticket::validate_join_commit(&bad, &policy, w.now),
            ticket::CommitValidation::Contradicted
        ));
    }
}
