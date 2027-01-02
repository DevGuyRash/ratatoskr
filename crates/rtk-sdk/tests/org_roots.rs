//! Live pinned org trust (§18.6): an org root rotates only with the old root and the org's
//! signer threshold, the rotation reaches members through the spaces they share, and a declared
//! compromise makes the org's admissions stale until the root is re-pinned out of band.
mod common;

use common::{Member, WAIT, eventually, introduce, join};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_identity::{
    IdentityAuthorityKeyCertificate, OrgRootRotation, OrgRootStatement, RootCompromiseStatement,
    SignedOrgRootRotation,
};
use rtk_policy::SpaceTemplate;
use rtk_proto::{PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, JoinDecision, SpaceKind};
use rtk_types::{DurationMs, HasOutcome, Outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_root_is_relayed_and_a_compromised_one_makes_admissions_stale() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9301, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9302, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9303, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    // What the authority key signed and this endpoint did not issue itself is told apart (§18.6).
    let known = alice
        .endpoint
        .issued_credentials(pki.authority.verifying_key())
        .await
        .unwrap();
    let principals = |held: &[rtk_sdk::IssuedCredential]| -> std::collections::BTreeSet<_> {
        held.iter()
            .map(|held| held.credential.principal_id)
            .collect()
    };
    assert_eq!(principals(&known.issued), [alice.principal].into());
    assert_eq!(
        principals(&known.strangers),
        [bob.principal, carol.principal].into()
    );
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;

    // The old root and the org's signer threshold sign the rotation; the org re-certifies its
    // online key under the new root.
    let now = pki.now();
    let new_root = SigningKey::generate(&mut SeededRng::from_u64(9310), KeyClass::OrgRoot);
    let recertified = IdentityAuthorityKeyCertificate::sign(
        pki.org,
        pki.authority.verifying_key(),
        pki.authority_cert.issued_at,
        now.saturating_add(DurationMs::from_days(30)),
        &new_root,
    )
    .unwrap();
    let mut rotation = SignedOrgRootRotation::sign(
        OrgRootRotation {
            org: pki.org,
            old_root: pki.root.verifying_key(),
            new_root: new_root.verifying_key(),
            generation: 1,
            issued_at: now,
            agreed_by: pki.signers(),
            signers: pki.signers(),
            authorities: vec![recertified],
        },
        &pki.root,
        &new_root,
    )
    .unwrap();
    let unsigned = rotation.clone();
    rotation.add_signer(&pki.authority).unwrap();
    let statement = OrgRootStatement::Rotation { rotation };
    let late = Member::enroll(&pki, 9311, PrincipalKind::Human).await;
    let declaration = Signed::sign(
        RootCompromiseStatement {
            org: pki.org,
            root: pki.root.verifying_key(),
            compromised_since: now,
        },
        &pki.root,
    )
    .unwrap();
    late.endpoint
        .relay_org_root(OrgRootStatement::Compromise(declaration))
        .await
        .unwrap();
    assert!(
        !late
            .endpoint
            .relay_org_root(statement.clone())
            .await
            .unwrap()
    );
    assert_eq!(
        late.endpoint.covered_rotation(pki.org).await.unwrap(),
        Some((now, 1, now))
    );
    assert!(
        late.endpoint
            .org_root(pki.org)
            .await
            .unwrap()
            .is_compromised()
    );
    // Without the org's signer it does not verify.
    let unsigned = OrgRootStatement::Rotation { rotation: unsigned };
    assert!(alice.endpoint.relay_org_root(unsigned).await.is_err());
    assert!(
        alice
            .endpoint
            .relay_org_root(statement.clone())
            .await
            .unwrap()
    );
    assert!(
        !alice
            .endpoint
            .relay_org_root(statement.clone())
            .await
            .unwrap()
    );
    // A broker installed ahead can have filled a generation's historical
    // slots. The very same refusal must still stop a necessary successor.
    use rtk_broker::wire::{OrgRoots, ops};
    broker.answer(
        ops::ORG_ROOT_SUBMIT,
        Box::new(|_, _, _| Err(Outcome::CasConflict)),
    );
    for generation in [0, 1] {
        let reply = OrgRoots {
            root: new_root.verifying_key(),
            generation,
            statements: vec![],
            compromised: false,
        };
        broker.answer(
            ops::ORG_ROOT_READ,
            Box::new(move |_, _, _| Ok(rtk_codec::to_vec(&reply).unwrap())),
        );
        let result = alice
            .endpoint
            .sync_org_roots_with(&a, std::slice::from_ref(&statement))
            .await;
        if generation == 0 {
            assert_eq!(result.unwrap_err().outcome(), Outcome::CasConflict);
        } else {
            assert!(result.unwrap().is_empty());
        }
    }
    let rotated = alice.endpoint.org_root(pki.org).await.unwrap();
    assert_eq!(rotated.key(), new_root.verifying_key());
    assert_eq!(rotated.generation(), 1);
    // A founder restarting from the final offline pin has not relayed
    // anything. The signed path preserves its partner list on first open.
    let dir = tempfile::tempdir().unwrap();
    let mut config = pki.config(std::sync::Arc::new(rtk_crypto::MemoryKeyStore::new()), 9380);
    config.trust.org_roots[0] = rotated.clone();
    let store = rtk_store::EndpointStore::open(dir.path().join("pin.db")).unwrap();
    let restarted = rtk_sdk::Endpoint::create(store, config).await.unwrap();
    let list = pki.partners(vec![
        pki.separate_org(9)
            .connection("127.0.0.1:9443".parse().unwrap(), vec![1; 32]),
    ]);
    assert!(restarted.trust_partners(Some(list.clone())).await.is_err());
    restarted
        .remember_installed_rotations(pki.org, vec![statement])
        .await
        .unwrap();
    restarted.trust_partners(Some(list)).await.unwrap();
    assert_eq!(restarted.partners().await.unwrap().unwrap().len(), 1);
    // The member of the shared space applies the relayed rotation.
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .org_root(pki.org)
            .await
            .is_ok_and(|root| root.key() == new_root.verifying_key())
    })
    .await;
    // Credentials of the org still verify through the re-certified authority key.
    alice
        .endpoint
        .record_principal(carol.facts.clone())
        .await
        .unwrap();

    // The new root declares itself compromised: from then on the org's admissions are stale.
    let compromise = Signed::sign(
        RootCompromiseStatement {
            org: pki.org,
            root: new_root.verifying_key(),
            compromised_since: now,
        },
        &new_root,
    )
    .unwrap();
    assert!(
        bob.endpoint
            .relay_org_root(OrgRootStatement::Compromise(compromise))
            .await
            .unwrap()
    );
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .org_root_compromised_since(pki.org)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let JoinDecision::Offer(offer) = carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("carol's manifest admits the join")
    };
    assert_eq!(
        alice.endpoint.admit(*offer).await.unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
}

/// §18.6: a root and its authority key were stolen, so both were replaced and pinned by hand. The
/// space two members shared goes on once both pinned them, and then admits somebody new.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_goes_on_and_grows_after_its_members_pinned_another_root() {
    let mut pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 9321, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 9322, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    a.stop().await.unwrap();
    b.stop().await.unwrap();

    let mut rng = SeededRng::from_u64(9320);
    pki.root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    pki.authority = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    pki.authority_cert = IdentityAuthorityKeyCertificate::sign(
        pki.org,
        pki.authority.verifying_key(),
        pki.authority_cert.issued_at,
        pki.now().saturating_add(DurationMs::from_days(30)),
        &pki.root,
    )
    .unwrap();
    let again: Vec<_> = [&alice, &bob]
        .map(|member| {
            Signed::sign(member.facts.credential.statement.clone(), &pki.authority).unwrap()
        })
        .into();
    for member in [&mut alice, &mut bob] {
        // Under the new root nothing the old authority signed counts until it is signed again.
        member.reopen(&pki).await;
        let original = member.endpoint.identity().await.unwrap();
        let mut stripped = original.credential.statement.clone();
        stripped.require_home().unwrap();
        stripped.home_nonce = None;
        let changed = Signed::sign(stripped, &pki.authority).unwrap();
        assert_eq!(
            member
                .endpoint
                .take_on_reissued(pki.authority_cert.clone(), vec![changed], vec![])
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        assert_eq!(member.endpoint.identity().await.unwrap(), original);
        for _ in 0..2 {
            member
                .endpoint
                .take_on_reissued(pki.authority_cert.clone(), again.clone(), Vec::new())
                .await
                .unwrap();
        }
        let renewed = member.endpoint.identity().await.unwrap();
        assert_eq!(renewed.authority, pki.authority_cert);
        assert_eq!(renewed.credential.statement, original.credential.statement);
        broker.replay_evidence(&member.endpoint, space).await;
        member.endpoint.complete_resync().await.unwrap();
        // The new root's declaration follows the one the member holds from the old root.
        let posture = pki
            .posture(&member.endpoint, 2, rtk_types::EnforcementClass::X0)
            .await;
        member.endpoint.record_posture(posture).await.unwrap();
        member.facts = member
            .endpoint
            .identity_facts(member.principal)
            .await
            .unwrap();
    }
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let hears = async |from: &Member, to: &Member, words: &'static str| {
        common::confirm_growth(from, space).await;
        let thread = from.endpoint.space_info(space).await.unwrap().main_thread;
        from.endpoint
            .send(rtk_sdk::Compose::new(
                space,
                thread,
                rtk_proto::Payload::Text(rtk_proto::TextPayload {
                    text: words.into(),
                    supersedes: None,
                }),
            ))
            .await
            .unwrap();
        eventually(&to.endpoint, || async {
            !to.endpoint
                .search(space, words.into(), 1)
                .await
                .unwrap()
                .is_empty()
        })
        .await;
    };
    hears(&alice, &bob, "still here").await;
    hears(&bob, &alice, "so am I").await;

    let carol = Member::enroll(&pki, 9323, PrincipalKind::Human).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    c.connected(WAIT).await.unwrap();
    join(&pki, &alice, &a, &carol, space).await;
    hears(&carol, &bob, "hello from a newcomer").await;
    hears(&bob, &carol, "welcome").await;
}

/// §18.6: what was signed again when a root was replaced runs out before some members come to pin it,
/// their own credential or somebody else's. Each goes on all the same, and nobody comes back who was
/// left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_pin_a_replaced_root_after_credentials_under_it_ran_out() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let mut pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let mut alice = Member::enroll(&pki, 9331, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 9332, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9333, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;

    let mut rng = SeededRng::from_u64(9330);
    let former = pki.authority_cert.clone();
    pki.root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    pki.authority = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    pki.authority_cert = IdentityAuthorityKeyCertificate::sign(
        pki.org,
        pki.authority.verifying_key(),
        former.issued_at,
        pki.now().saturating_add(DurationMs::from_days(30)),
        &pki.root,
    )
    .unwrap();
    let mut short = bob.facts.credential.statement.clone();
    short.expiry = pki.now().saturating_add(DurationMs::from_hours(1));
    let short = Signed::sign(short, &pki.authority).unwrap();
    let again = vec![
        // Carol was left out: what she shows is still signed with the key the org gave up.
        carol.facts.credential.clone(),
        short.clone(),
        Signed::sign(alice.facts.credential.statement.clone(), &pki.authority).unwrap(),
    ];
    let expelled = Signed::sign(
        rtk_identity::Expulsion {
            device: None,
            principal: carol.principal,
            org: pki.org,
            at: pki.now(),
        },
        &pki.authority,
    )
    .unwrap();

    // Bob's credential is over when Alice pins the root, though the one she held of him was not.
    clock.advance(DurationMs::from_days(1));
    alice.reopen(&pki).await;
    alice
        .endpoint
        .take_on_reissued(
            pki.authority_cert.clone(),
            again.clone(),
            vec![expelled.clone()],
        )
        .await
        .unwrap();
    let own = alice.endpoint.identity().await.unwrap();
    assert_eq!(own.authority, pki.authority_cert);
    let of_bob = alice.endpoint.identity_facts(bob.principal).await.unwrap();
    assert_eq!(of_bob.credential, short);
    assert_eq!(of_bob.authority, pki.authority_cert);
    let of_carol = alice
        .endpoint
        .identity_facts(carol.principal)
        .await
        .unwrap();
    assert_eq!(of_carol.authority, former);

    // Bob comes back when the authority's certificate is over as well, and is then renewed.
    clock.advance(DurationMs::from_days(60));
    bob.reopen(&pki).await;
    bob.endpoint
        .take_on_reissued(pki.authority_cert.clone(), again, vec![expelled])
        .await
        .unwrap();
    assert!(bob.endpoint.credential_expiry().await.unwrap() < pki.now());
    let renewal = rtk_identity::CredentialRenewal::sign(
        &short.statement,
        pki.authority_cert.renewed(&pki.root, pki.now()).unwrap(),
        &pki.authority,
        rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
        pki.now(),
    )
    .unwrap();
    assert!(bob.endpoint.take_renewal(renewal).await.unwrap());
    assert!(bob.endpoint.credential_expiry().await.unwrap() > pki.now());
}

/// Re-signing an announcement must not start a second objection window or
/// change the digest a surviving device used to object (§4.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacing_both_keys_keeps_the_original_recovery_windows() {
    use rtk_broker::wire::{AuthorityAccess, IdentityAuthorityAccess};
    use rtk_identity::{
        AnnouncementSigner, IdentityRecord, RecoveryAnnouncement, RecoveryEventKind as Kind,
        RecoveryState,
    };
    for kind in [Kind::IdentityReissued, Kind::ControllerSetReestablished] {
        let mut pki = common::system_pki();
        let broker = pki.sqlite_broker();
        broker.keep_journal(vec![]);
        let mut person = Member::enroll(&pki, 9361, PrincipalKind::Human).await;
        let client = BrokerClient::start(person.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        let principal = person.principal;
        let now = pki.now();
        let mut rng = SeededRng::from_u64(9362);
        let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
        let controller_set = (kind == Kind::ControllerSetReestablished).then(|| {
            rtk_proto::ControllerSet::new(
                2,
                vec![rtk_proto::KeyMaterial::Ed25519(controller.verifying_key())],
                1,
                1,
            )
            .unwrap()
        });
        let record = IdentityRecord::Recovery {
            authority: Some(pki.authority_cert.clone()),
            certificate: None,
            controllers: None,
            code: None,
            announcement: Signed::sign(
                RecoveryAnnouncement {
                    principal,
                    kind,
                    signer: AnnouncementSigner::Authority,
                    device: None,
                    approving_device: None,
                    removed_device: None,
                    replacement: None,
                    org: Some(pki.org),
                    controller_set,
                    proposed_at: now,
                },
                &pki.authority,
            )
            .unwrap(),
        };
        let access = AuthorityAccess {
            access: Signed::sign(
                IdentityAuthorityAccess {
                    org: pki.org,
                    principal,
                    issued_at: now,
                },
                &pki.authority,
            )
            .unwrap(),
            authority: pki.authority_cert.clone(),
        };
        let receipt = person
            .endpoint
            .authority_submit(&client, access, record)
            .await
            .unwrap()
            .receipt
            .statement;
        client.stop().await.unwrap();
        let before = person
            .endpoint
            .identity_events(principal)
            .await
            .unwrap()
            .recoveries
            .pop()
            .unwrap();
        assert!(matches!(before.state, RecoveryState::WindowOpen { .. }));
        let held = person
            .endpoint
            .issued_credentials(pki.authority.verifying_key())
            .await
            .unwrap();
        assert_eq!(held.decisions.len(), 1);
        let mut old = person.endpoint.org_root(pki.org).await.unwrap();
        let decision = &held.decisions[0];
        assert!(decision.retain_under(&old, &[]));
        old.apply_compromise(
            &Signed::sign(
                RootCompromiseStatement {
                    org: pki.org,
                    root: pki.root.verifying_key(),
                    compromised_since: receipt.sequenced_at,
                },
                &pki.root,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(!decision.retain_under(&old, &[]));
        assert!(!decision.retain_under(&old, &[(principal, receipt.position + 1)]));
        assert!(decision.retain_under(&old, &[(principal, receipt.position)]));
        pki.root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
        pki.authority = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
        pki.authority_cert = IdentityAuthorityKeyCertificate::sign(
            pki.org,
            pki.authority.verifying_key(),
            pki.authority_cert.issued_at,
            now.saturating_add(DurationMs::from_days(30)),
            &pki.root,
        )
        .unwrap();
        let decision = held.decisions[0]
            .clone()
            .reissue(&pki.authority, &pki.authority_cert)
            .unwrap();
        let own = Signed::sign(person.facts.credential.statement.clone(), &pki.authority).unwrap();
        person.reopen(&pki).await;
        person
            .endpoint
            .take_on_reissued_with_decisions(
                pki.authority_cert.clone(),
                vec![own],
                vec![],
                vec![decision],
            )
            .await
            .unwrap();
        // A newly installed device knows only the new authority and the
        // receipts handed over. The replacement signature comes last.
        let late = Member::enroll(&pki, 9361, PrincipalKind::Human).await;
        let client = BrokerClient::start(person.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        let access = AuthorityAccess {
            access: Signed::sign(
                IdentityAuthorityAccess {
                    org: pki.org,
                    principal,
                    issued_at: pki.now(),
                },
                &pki.authority,
            )
            .unwrap(),
            authority: pki.authority_cert.clone(),
        };
        assert!(
            person
                .endpoint
                .publish_decisions(&client, access.clone())
                .await
                .unwrap()
        );
        assert!(
            !person
                .endpoint
                .publish_decisions(&client, access)
                .await
                .unwrap()
        );
        let notices = person.endpoint.identity_notices().await.unwrap();
        late.endpoint.take_identity_notices(notices).await.unwrap();
        assert_eq!(late.endpoint.identity_journal_through().await.unwrap(), 0);
        let pages = person
            .endpoint
            .identity_handover(&client, principal, None)
            .await
            .unwrap();
        let mut incomplete = pages.clone();
        incomplete[0].entries.remove(0);
        assert!(
            late.endpoint
                .take_identity_handover(incomplete)
                .await
                .is_err()
        );
        assert!(
            late.endpoint
                .take_identity_handover(pages[..pages.len() - 1].to_vec())
                .await
                .is_err()
        );
        assert_eq!(late.endpoint.identity_journal_through().await.unwrap(), 0);
        let end = pages.last().unwrap().through;
        assert!(end > receipt.position);
        late.endpoint
            .take_identity_handover(pages.clone())
            .await
            .unwrap();
        late.endpoint.take_identity_handover(pages).await.unwrap();
        assert_eq!(late.endpoint.identity_journal_through().await.unwrap(), end);
        let replay = late.endpoint.identity_events(principal).await.unwrap();
        assert_eq!(replay.recoveries.len(), 1);
        assert_eq!(replay.recoveries[0].position, receipt.position);
        assert_eq!(replay.recoveries[0].state, before.state);
        replay.recoveries[0]
            .announcement
            .verify(&pki.authority.verifying_key())
            .unwrap();
        client.stop().await.unwrap();
        let after = person
            .endpoint
            .identity_events(principal)
            .await
            .unwrap()
            .recoveries
            .pop()
            .unwrap();
        assert_eq!(after.position, receipt.position);
        assert_eq!(after.sequenced_at, receipt.sequenced_at);
        assert_eq!(after.state, before.state);
        assert_eq!(
            after.event.unwrap().digest().unwrap(),
            before.event.unwrap().digest().unwrap()
        );
        after
            .announcement
            .verify(&pki.authority.verifying_key())
            .unwrap();
    }
}

/// A lost member's re-issuance is signed again when the root is replaced, or left out then (§4.6,
/// §18.6). Kept, it still enrolls the reserved successor once its window ends. Left out, it
/// enrolls nobody. An invitation from before the replacement works in neither case.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_reissue_kept_through_a_root_replacement_is_delivered() {
    for kept in [true, false] {
        reissued_across_a_replacement(kept).await;
    }
}

async fn reissued_across_a_replacement(kept: bool) {
    use rtk_broker::wire::{AuthorityAccess, IdentityAuthorityAccess};
    use rtk_identity::{
        AnnouncementSigner, IdentityRecord, RecoveryAnnouncement, RecoveryEventKind,
    };
    let clock = common::OffClock::default();
    let mut pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    broker.keep_journal(vec![]);
    let mut operator = Member::enroll(&pki, 9371, PrincipalKind::Human).await;
    let lost = Member::enroll(&pki, 9372, PrincipalKind::Agent).await;
    introduce(&operator, &lost).await;
    let previous = lost.principal;
    let mut rng = SeededRng::from_u64(9373);
    let recipient = rtk_crypto::X25519Secret::generate(&mut rng);
    let issue = async |pki: &common::Pki, operator: &Member, nonce: u8| {
        let announcement = Signed::sign(
            RecoveryAnnouncement {
                principal: previous,
                kind: RecoveryEventKind::IdentityReissued,
                signer: AnnouncementSigner::Authority,
                device: None,
                approving_device: None,
                removed_device: None,
                replacement: Some([nonce; 16]),
                org: Some(pki.org),
                controller_set: None,
                proposed_at: pki.now(),
            },
            &pki.authority,
        )
        .unwrap();
        let grant = operator
            .endpoint
            .issue_reissue_ticket(
                recipient.public_key(),
                PrincipalKind::Agent,
                rtk_types::KeyCustody::PrincipalHeld,
                previous,
                announcement.clone(),
            )
            .await
            .unwrap();
        (announcement, grant)
    };
    // What the machine behind `seed` brings back to redeem `grant`.
    let claim = async |pki: &common::Pki, seed: u64, grant: rtk_identity::TicketGrant| {
        let handoff = rtk_sdk::TicketHandoff::open(grant, &recipient).unwrap();
        let device = common::NewDevice::create(pki, seed).await;
        let controllers = common::controllers(handoff.ticket.principal.unwrap());
        let presented = device
            .endpoint
            .present_enrollment_ticket(handoff.ticket, controllers, None, None, None)
            .await
            .unwrap();
        let rtk_sdk::TicketPresented::Presentation(presentation) = presented else {
            panic!("an agent needs no ceremony of its own")
        };
        handoff.bearer.claim(*presentation).unwrap()
    };

    let (announcement, before) = issue(&pki, &operator, 1).await;
    let reserved = before.ticket.principal.unwrap();
    let access = AuthorityAccess {
        access: Signed::sign(
            IdentityAuthorityAccess {
                org: pki.org,
                principal: previous,
                issued_at: pki.now(),
            },
            &pki.authority,
        )
        .unwrap(),
        authority: pki.authority_cert.clone(),
    };
    let client = BrokerClient::start(operator.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    operator
        .endpoint
        .authority_submit(
            &client,
            access,
            IdentityRecord::Recovery {
                authority: Some(pki.authority_cert.clone()),
                certificate: None,
                controllers: None,
                code: None,
                announcement,
            },
        )
        .await
        .unwrap();
    client.stop().await.unwrap();
    let old_claim = claim(&pki, 9374, before).await;

    let held = operator
        .endpoint
        .issued_credentials(pki.authority.verifying_key())
        .await
        .unwrap();
    assert_eq!(held.decisions.len(), 1);
    pki.root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    pki.authority = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    pki.authority_cert = IdentityAuthorityKeyCertificate::sign(
        pki.org,
        pki.authority.verifying_key(),
        pki.authority_cert.issued_at,
        pki.now().saturating_add(DurationMs::from_days(30)),
        &pki.root,
    )
    .unwrap();
    let credentials = [&operator, &lost]
        .map(|member| {
            Signed::sign(member.facts.credential.statement.clone(), &pki.authority).unwrap()
        })
        .to_vec();
    let decisions = held
        .decisions
        .into_iter()
        .filter(|_| kept)
        .map(|decision| {
            decision
                .reissue(&pki.authority, &pki.authority_cert)
                .unwrap()
        })
        .collect();
    operator.reopen(&pki).await;
    operator
        .endpoint
        .take_on_reissued_with_decisions(pki.authority_cert.clone(), credentials, vec![], decisions)
        .await
        .unwrap();

    let (_, after) = issue(&pki, &operator, 2).await;
    assert_eq!(after.ticket.principal == Some(reserved), kept);
    let new_claim = claim(&pki, 9375, after).await;
    let redeem = async |claim: &rtk_identity::TicketClaim| {
        let claim = rtk_codec::from_slice(&rtk_codec::to_vec(claim).unwrap()).unwrap();
        operator
            .endpoint
            .redeem_enrollment_ticket(claim, pki.authority.clone())
            .await
            .map(|approval| approval.credential.statement.principal_id)
            .map_err(|error| error.outcome())
    };
    assert_eq!(redeem(&new_claim).await, Err(Outcome::PolicyDenied));
    clock.advance(DurationMs::from_hours(73));
    assert_eq!(redeem(&old_claim).await, Err(Outcome::NotAdmitted));
    let delivered = redeem(&new_claim).await;
    if kept {
        assert_eq!(delivered, Ok(reserved));
    } else {
        // Nobody journaled the new announcement, and the old decision counts for nothing.
        assert_eq!(delivered, Err(Outcome::PolicyDenied));
    }
}

/// §4.2: a parent principal gets a ticket for an agent of its own. Only its device can ask, each
/// request counts once and for ten minutes, and nobody fills the authority's store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_holds_no_authority_brings_in_an_agent_of_its_own() {
    let clock = common::OffClock::default();
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let operator = Member::enroll(&pki, 9381, PrincipalKind::Human).await;
    let parent = Member::enroll(&pki, 9382, PrincipalKind::Human).await;
    let stranger = Member::enroll(&pki, 9383, PrincipalKind::Agent).await;
    let mut rng = SeededRng::from_u64(9384);
    let mut recipient = || rtk_crypto::X25519Secret::generate(&mut rng);
    let issue = async |request: Signed<rtk_sdk::AgentTicketRequest>| {
        operator
            .endpoint
            .issue_agent_ticket(request)
            .await
            .map_err(|error| error.outcome())
    };

    // The authority knows no device of somebody it never met.
    let key = recipient();
    let asked = stranger
        .endpoint
        .request_agent_ticket(key.public_key(), true)
        .await
        .unwrap();
    assert_eq!(issue(asked.clone()).await.err(), Some(Outcome::NotAdmitted));
    introduce(&operator, &parent).await;
    introduce(&operator, &stranger).await;
    // Nobody allowed this agent to add agents.
    let refused = issue(asked.clone()).await.unwrap().err();
    assert_eq!(refused, Some(rtk_sdk::AgentTicketRefusal::NotAllowed));
    // A member can't ask in another one's name.
    let mut forged = asked;
    forged.statement.parent = parent.principal;
    forged.statement.device = parent.device;
    assert_eq!(issue(forged).await.err(), Some(Outcome::NotAdmitted));

    let asked = parent
        .endpoint
        .request_agent_ticket(key.public_key(), true)
        .await
        .unwrap();
    let grant = issue(asked.clone()).await.unwrap().unwrap();
    assert_eq!(
        grant.ticket.issuer,
        rtk_identity::TicketIssuer::Principal(parent.principal)
    );
    assert_eq!(issue(asked).await.err(), Some(Outcome::CasConflict));
    let late = parent
        .endpoint
        .request_agent_ticket(recipient().public_key(), false)
        .await
        .unwrap();
    clock.advance(DurationMs::from_mins(11));
    assert_eq!(issue(late).await.err(), Some(Outcome::PolicyInputStale));

    // The agent makes its keys, and the operator's authority certifies it from the claim.
    let handoff = rtk_sdk::TicketHandoff::open(grant, &key).unwrap();
    let device = common::NewDevice::create(&pki, 9385).await;
    let principal = handoff.ticket.principal.unwrap();
    let presented = device
        .endpoint
        .present_enrollment_ticket(
            handoff.ticket,
            common::controllers(principal),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let rtk_sdk::TicketPresented::Presentation(presentation) = presented else {
        panic!("an agent needs no ceremony of its own")
    };
    let approval = operator
        .endpoint
        .redeem_enrollment_ticket(
            handoff.bearer.claim(*presentation).unwrap(),
            pki.authority.clone(),
        )
        .await
        .unwrap();
    assert_eq!(approval.credential.statement.kind, PrincipalKind::Agent);
    let identity = device.endpoint.install_link(approval).await.unwrap();
    assert_eq!(identity.credential.statement.principal_id, principal);

    // Everybody reads whose agent it is.
    let who = operator.endpoint.who(principal).await.unwrap();
    assert_eq!(
        who.agent_of,
        Some(rtk_sdk::AgentOf::Member(parent.principal, None))
    );
    assert!(
        who.to_string()
            .contains(&format!("added by {}", parent.principal))
    );

    // Its parent allowed it to add agents. What it adds counts as its parent's, in one family.
    let mut ask = async |member: &rtk_sdk::Endpoint| {
        let key = recipient().public_key();
        issue(member.request_agent_ticket(key, false).await.unwrap())
            .await
            .unwrap()
            .err()
    };
    let choose = async |from, per_day, live| {
        let rules = rtk_sdk::AgentTicketRules {
            from,
            per_day,
            live,
        };
        let set = operator.endpoint.configure_agent_tickets(rules).await;
        set.unwrap();
    };
    use rtk_sdk::{AgentTicketRefusal as Refusal, MayAddAgents::*};
    choose(Operator, 16, 64).await;
    assert_eq!(ask(&parent.endpoint).await, Some(Refusal::OperatorAdds));
    choose(People, 16, 64).await;
    assert_eq!(ask(&device.endpoint).await, Some(Refusal::PeopleAdd));
    choose(PeopleAndAllowedAgents, 16, 1).await;
    assert_eq!(ask(&parent.endpoint).await, Some(Refusal::Live(1)));
    choose(PeopleAndAllowedAgents, 16, 64).await;
    for asked in 1..16 {
        let member = if asked % 2 == 0 {
            &parent.endpoint
        } else {
            &device.endpoint
        };
        assert_eq!(ask(member).await, None);
    }
    for member in [&parent.endpoint, &device.endpoint] {
        assert_eq!(ask(member).await, Some(Refusal::Day(16)));
    }

    let through = async |since| {
        let agents = operator.endpoint.agents_through(parent.principal, since);
        agents.await.unwrap()
    };
    assert_eq!(through(None).await, [principal]);
    let later = operator
        .endpoint
        .now()
        .saturating_add(DurationMs::from_mins(1));
    assert!(through(Some(later)).await.is_empty());
}

/// §4.2 and §4.7. The parent's authority must still hold when its agent arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expulsion_ends_both_pending_requests_and_unused_agent_tickets() {
    use rtk_broker::wire::{AuthorityAccess, IdentityAuthorityAccess};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    broker.keep_journal(vec![]);
    let operator = Member::enroll(&pki, 9391, PrincipalKind::Human).await;
    let parent = Member::enroll(&pki, 9392, PrincipalKind::Human).await;
    introduce(&operator, &parent).await;
    let mut rng = SeededRng::from_u64(9393);
    let recipient = rtk_crypto::X25519Secret::generate(&mut rng);
    let ask = async |key| {
        parent
            .endpoint
            .request_agent_ticket(key, false)
            .await
            .unwrap()
    };
    let authority = &operator.endpoint;
    let grant = authority
        .issue_agent_ticket(ask(recipient.public_key()).await)
        .await
        .unwrap()
        .unwrap();
    let waiting = ask(rtk_crypto::X25519Secret::generate(&mut rng).public_key()).await;
    let handoff = rtk_sdk::TicketHandoff::open(grant, &recipient).unwrap();
    let agent = common::NewDevice::create(&pki, 9394).await;
    let id = handoff.ticket.principal.unwrap();
    let rtk_sdk::TicketPresented::Presentation(presentation) = agent
        .endpoint
        .present_enrollment_ticket(handoff.ticket, common::controllers(id), None, None, None)
        .await
        .unwrap()
    else {
        panic!("agent presentation")
    };
    let claim = handoff.bearer.claim(*presentation).unwrap();
    let client = BrokerClient::start(authority.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let access = AuthorityAccess {
        access: Signed::sign(
            IdentityAuthorityAccess {
                org: pki.org,
                principal: parent.principal,
                issued_at: pki.now(),
            },
            &pki.authority,
        )
        .unwrap(),
        authority: pki.authority_cert.clone(),
    };
    authority
        .authority_submit(
            &client,
            access,
            rtk_identity::IdentityRecord::Expulsion {
                expulsion: Signed::sign(
                    rtk_identity::Expulsion {
                        org: pki.org,
                        principal: parent.principal,
                        device: None,
                        at: pki.now(),
                    },
                    &pki.authority,
                )
                .unwrap(),
                authority: pki.authority_cert.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        authority
            .issue_agent_ticket(waiting)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    assert_eq!(
        authority
            .redeem_enrollment_ticket(claim, pki.authority.clone())
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotAdmitted
    );
    client.stop().await.unwrap();
}

/// An agent asks `authority` for its identity with the ticket in `grant`, which `key` opens.
async fn redeems(
    pki: &common::Pki,
    authority: &rtk_sdk::Endpoint,
    grant: rtk_identity::TicketGrant,
    key: &rtk_crypto::X25519Secret,
    seed: u64,
) -> Result<rtk_types::PrincipalId, Outcome> {
    let handoff = rtk_sdk::TicketHandoff::open(grant, key).unwrap();
    let agent = common::NewDevice::create(pki, seed).await;
    let id = handoff.ticket.principal.unwrap();
    let presented = agent
        .endpoint
        .present_enrollment_ticket(handoff.ticket, common::controllers(id), None, None, None)
        .await
        .unwrap();
    let rtk_sdk::TicketPresented::Presentation(presentation) = presented else {
        panic!("an agent needs no ceremony of its own")
    };
    let claim = handoff.bearer.claim(*presentation).unwrap();
    authority
        .redeem_enrollment_ticket(claim, pki.authority.clone())
        .await
        .map(|_| id)
        .map_err(|error| error.outcome())
}

/// §4.2, §4.7: a ticket for an agent rests on the device that asked for it. Others of the same
/// member stay. Until it is used, the member and the authority's operator read it and end it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ticket_for_an_agent_ends_with_the_device_that_asked_for_it() {
    use rtk_broker::wire::{AuthorityAccess, IdentityAuthorityAccess};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    broker.keep_journal(vec![]);
    let operator = Member::enroll(&pki, 9411, PrincipalKind::Human).await;
    let mut parent = Member::enroll(&pki, 9412, PrincipalKind::Human).await;
    let second = parent.link_device(&pki, 9413).await;
    let stranger = Member::enroll(&pki, 9414, PrincipalKind::Human).await;
    introduce(&operator, &parent).await;
    introduce(&operator, &stranger).await;
    let authority = &operator.endpoint;
    let mut rng = SeededRng::from_u64(9415);
    let mut granted = Vec::new();
    for device in [&parent, &parent, &parent, &second] {
        let key = rtk_crypto::X25519Secret::generate(&mut rng);
        let asked = device
            .endpoint
            .request_agent_ticket(key.public_key(), false)
            .await
            .unwrap();
        let grant = authority.issue_agent_ticket(asked).await.unwrap();
        granted.push((grant.unwrap(), key));
    }
    let id = |at: usize| granted[at].0.ticket.id;
    let (kept, withdrawn, by_operator, by_second) = (id(0), id(1), id(2), id(3));
    let ids = |open: &[rtk_sdk::OpenTicket]| -> std::collections::HashSet<_> {
        open.iter().map(|ticket| ticket.id).collect()
    };
    let asks = async |member: &Member, withdraw| {
        let asked = member.endpoint.request_open_tickets(withdraw).await;
        authority
            .answer_open_tickets(asked.unwrap())
            .await
            .map_err(|error| error.outcome())
    };

    let all = asks(&parent, None).await.unwrap().open;
    assert_eq!(ids(&all), [kept, withdrawn, by_operator, by_second].into());
    assert!(all.iter().all(|ticket| ticket.stands));
    // A stranger reads of none of them and ends none.
    assert!(asks(&stranger, None).await.unwrap().open.is_empty());
    let refused = asks(&stranger, Some(kept)).await;
    assert_eq!(refused.err(), Some(Outcome::NotFound));
    let left = asks(&parent, Some(withdrawn)).await.unwrap().open;
    assert_eq!(ids(&left), [kept, by_operator, by_second].into());
    let ended = authority.cancel_enrollment_ticket(by_operator).await;
    assert_eq!(ended.unwrap(), None);

    let client = BrokerClient::start(authority.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let access = AuthorityAccess {
        access: Signed::sign(
            IdentityAuthorityAccess {
                org: pki.org,
                principal: parent.principal,
                issued_at: pki.now(),
            },
            &pki.authority,
        )
        .unwrap(),
        authority: pki.authority_cert.clone(),
    };
    let expulsion = rtk_identity::Expulsion {
        org: pki.org,
        principal: parent.principal,
        device: Some(second.device),
        at: pki.now(),
    };
    let record = rtk_identity::IdentityRecord::Expulsion {
        expulsion: Signed::sign(expulsion, &pki.authority).unwrap(),
        authority: pki.authority_cert.clone(),
    };
    authority
        .authority_submit(&client, access, record)
        .await
        .unwrap();
    let open = authority.open_tickets().await.unwrap();
    let stands = |id| open.iter().find(|held| held.id == id).unwrap().stands;
    assert!(stands(kept) && !stands(by_second));

    let mut outcomes = Vec::new();
    for (seed, (grant, key)) in (9416..).zip(granted) {
        outcomes.push(redeems(&pki, authority, grant, &key, seed).await);
    }
    let agent = outcomes[0].clone().unwrap();
    for refused in &outcomes[1..] {
        assert_eq!(*refused, Err(Outcome::NotAdmitted));
    }
    // Whoever used it is named when somebody wants it back.
    assert_eq!(
        asks(&parent, Some(kept)).await.unwrap().used_by,
        Some(agent)
    );
    // What a thief asked for lately ends, and nothing else.
    let key = rtk_crypto::X25519Secret::generate(&mut rng);
    let asked = parent
        .endpoint
        .request_agent_ticket(key.public_key(), false);
    let late = authority.issue_agent_ticket(asked.await.unwrap()).await;
    let late = late.unwrap().unwrap();
    let after = pki.now().saturating_add(DurationMs::from_mins(1));
    let ends = async |since| {
        authority
            .withdraw_tickets_for(parent.principal, since)
            .await
            .unwrap()
    };
    assert_eq!(ends(Some(after)).await, 0);
    assert!(ends(None).await >= 1);
    assert_eq!(
        redeems(&pki, authority, late, &key, 9421).await,
        Err(Outcome::NotAdmitted)
    );
    client.stop().await.unwrap();
}

/// §4.7, §13.3: whoever ends a family reads of an agent whose credential ran out too, since it can
/// renew it. The authority holds no record about this parent's probation, so the agent begins on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_family_names_lapsed_agents_and_begins_on_probation_where_nobody_knows() {
    let clock = common::OffClock::default();
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let operator = Member::enroll(&pki, 9431, PrincipalKind::Human).await;
    let parent = Member::enroll(&pki, 9432, PrincipalKind::Human).await;
    introduce(&operator, &parent).await;
    let authority = &operator.endpoint;
    let key = rtk_crypto::X25519Secret::generate(&mut SeededRng::from_u64(9433));
    let asked = parent
        .endpoint
        .request_agent_ticket(key.public_key(), false);
    let grant = authority.issue_agent_ticket(asked.await.unwrap()).await;
    let grant = grant.unwrap().unwrap();
    let agent = redeems(&pki, authority, grant, &key, 9434).await.unwrap();
    let probation = authority.members_on_probation().await.unwrap();
    assert!(probation.contains_key(&agent));
    assert!(!probation.contains_key(&parent.principal));

    let through = async || {
        let agents = authority.agents_through(parent.principal, None).await;
        agents.unwrap()
    };
    assert_eq!(through().await, [agent]);
    let expiry = authority.identity_facts(agent).await.unwrap();
    let expiry = expiry.credential.statement.expiry;
    clock.advance(expiry.saturating_since(pki.now()));
    clock.advance(DurationMs::from_mins(1));
    assert_eq!(through().await, [agent]);
}
