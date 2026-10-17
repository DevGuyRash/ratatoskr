//! Public SDK behavior not covered by the daemon tests: sequence barriers, membership facts,
//! hold confirmations, and crash-safe day-cohort destruction (PRD §3.5, §7.5, §7.10, C1).
mod common;
use common::{Member, Pki, WAIT, eventually, introduce};
use rtk_crypto::KeyStore;
use rtk_labels::inventory::{
    Destination, DestinationId, DestinationKind, EgressDeclaration, ExpansionPolicy, Placement,
};
use rtk_labels::labels::{AdmissionPolicy, SpaceLabelPolicy};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, SpaceKind};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome};
use std::{collections::BTreeSet, sync::Arc};
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
fn destination(name: &str) -> Destination {
    let mut d = Destination {
        id: DestinationId([0; 16]),
        name: name.into(),
        kind: DestinationKind::ModelProvider {
            fallback: false,
            speech_or_realtime: false,
        },
        placement: Placement::EndpointLocal,
    };
    d.id = d.expected_id().unwrap();
    d
}
async fn declaration(
    member: &Member,
    space: rtk_types::SpaceId,
    destinations: Vec<Destination>,
) -> EgressDeclaration {
    EgressDeclaration {
        space,
        member: member.principal,
        device: member.device,
        policy_generation: member
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation,
        issued_at: member.endpoint.now(),
        refresh_interval: DurationMs::from_days(1),
        destinations,
        persists_plaintext_to_disk: true,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: Vec::new(),
        unknown_paths: Vec::new(),
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declarations_wait_for_sequence_and_destination_growth_holds_content_until_exact_confirmation()
 {
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10801, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 10802, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let local = destination("local model");
    let id = alice
        .endpoint
        .publish_egress_declaration(declaration(&alice, space, vec![local.clone()]).await, None)
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .authorize_egress_destination(space, local.id)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale,
        "queueing cannot authorize a new plaintext destination"
    );
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    alice
        .endpoint
        .authorize_egress_destination(space, local.id)
        .await
        .unwrap();
    let info = alice.endpoint.space_info(space).await.unwrap();
    let (id, _) = alice
        .endpoint
        .change_space_policy(
            space,
            info.policy_generation,
            rtk_sdk::space_management::PolicyChange {
                labels: Some(SpaceLabelPolicy {
                    egress_expansion: ExpansionPolicy::Hold,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let added = destination("independent fallback");
    let id = alice
        .endpoint
        .publish_egress_declaration(
            declaration(&alice, space, vec![local, added.clone()]).await,
            None,
        )
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        !bob.endpoint.egress_growth(space).await.unwrap().is_empty()
    })
    .await;
    let info = bob.endpoint.space_info(space).await.unwrap();
    let error = bob
        .endpoint
        .send_text(space, info.main_thread, "held content".into())
        .await
        .unwrap_err();
    let rtk_sdk::SdkError::CeremonyRequired(proposal) = error else {
        panic!("hold must return its exact proposal: {error}")
    };
    let rendered = bob.endpoint.proposal(proposal).await.unwrap();
    assert!(rendered.text.contains(&seq.0.to_string()));
    let key = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = |channel| {
        Signed::sign(
            rtk_proto::CeremonyConfirmation {
                proposal,
                class: rendered.proposal.class,
                decision: rtk_proto::CeremonyDecision::Confirm,
                rendered: rendered.digest,
                channel,
                device: bob.device,
                confirmed_at: bob.endpoint.now(),
            },
            &key,
        )
        .unwrap()
    };
    assert_eq!(
        bob.endpoint
            .approve_with_ceremony(
                proposal,
                confirmation(rtk_proto::CeremonyChannel::SharedShell)
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SeparationRequired
    );
    let ack = bob
        .endpoint
        .approve_with_ceremony(
            proposal,
            confirmation(rtk_proto::CeremonyChannel::SeparateDevice),
        )
        .await
        .unwrap();
    b.wait_accepted(ack, WAIT).await.unwrap();
    let send = bob
        .endpoint
        .send_text(space, info.main_thread, "confirmed content".into())
        .await
        .unwrap();
    b.wait_accepted(send, WAIT).await.unwrap();
    a.close().await;
    b.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_provenance_and_custody_are_real_and_closing_policy_preserves_marks() {
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10811, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 10812, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    let (change, _) = alice
        .endpoint
        .change_space_policy(
            space,
            Generation(1),
            rtk_sdk::space_management::PolicyChange {
                labels: Some(SpaceLabelPolicy {
                    admission: AdmissionPolicy::Open,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(change, WAIT).await.unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let before = alice.endpoint.space_inventories(space).await.unwrap();
    let provenance = before
        .roster
        .members
        .iter()
        .find(|m| m.certificate.device == bob.device)
        .unwrap()
        .admission
        .clone();
    assert!(provenance.host_satisfiable());
    assert_eq!(provenance.admitted_at.0, 1);
    let generation = alice
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .policy_generation;
    let (change, _) = alice
        .endpoint
        .change_space_policy(
            space,
            generation,
            rtk_sdk::space_management::PolicyChange {
                labels: Some(SpaceLabelPolicy::default()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(change, WAIT).await.unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().label,
        rtk_types::ConfidentialityLabel::OpenSealed,
        "closing admission cannot clear a present member's provenance"
    );
    let mut posture = bob
        .endpoint
        .posture(bob.device)
        .await
        .unwrap()
        .unwrap()
        .statement;
    posture.generation = Generation(2);
    posture.declaration.custodian = rtk_types::CustodianClass::Sc2;
    alice
        .endpoint
        .record_posture(Signed::sign(posture, &pki.root).unwrap())
        .await
        .unwrap();
    let inventories = alice.endpoint.space_inventories(space).await.unwrap();
    let member = inventories
        .roster
        .members
        .iter()
        .find(|m| m.certificate.device == bob.device)
        .unwrap();
    assert_eq!(member.custodian_class, rtk_types::CustodianClass::Sc2);
    assert_eq!(member.admission, provenance);
    let id = alice
        .endpoint
        .reattest_admission(space, bob.device)
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let final_state = alice.endpoint.space_inventories(space).await.unwrap();
    assert!(
        !final_state
            .roster
            .members
            .iter()
            .find(|m| m.certificate.device == bob.device)
            .unwrap()
            .admission
            .host_satisfiable()
    );
    assert!(
        final_state
            .history
            .ranges()
            .iter()
            .any(|r| r.decision.label == rtk_types::ConfidentialityLabel::OpenSealed)
    );
    a.close().await;
    b.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approved_destinations_are_checked_before_add_and_forged_join_declarations_never_create_membership()
 {
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10831, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 10832, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    let allowed = destination("approved local model");
    let (change, _) = alice
        .endpoint
        .change_space_policy(
            space,
            Generation(1),
            rtk_sdk::space_management::PolicyChange {
                labels: Some(SpaceLabelPolicy {
                    approved_destinations: Some(BTreeSet::from([allowed.id])),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(change, WAIT).await.unwrap();
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let generation = invitation.statement.policy.generation;
    let declaration = |destinations| EgressDeclaration {
        space,
        member: bob.principal,
        device: bob.device,
        policy_generation: generation,
        issued_at: pki.now(),
        refresh_interval: DurationMs::from_days(1),
        destinations,
        persists_plaintext_to_disk: true,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: Vec::new(),
        unknown_paths: Vec::new(),
    };
    bob.endpoint
        .prepare_join_egress(declaration(vec![destination("unapproved model")]))
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint
            .consider_invitation(invitation.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    assert_eq!(alice.endpoint.space_info(space).await.unwrap().epoch, 0);
    bob.endpoint
        .prepare_join_egress(declaration(vec![allowed]))
        .await
        .unwrap();
    let offer = match bob.endpoint.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&bob, space).await,
        other => panic!("approved declaration should allow the consent-gated join: {other:?}"),
    };
    let mut forged = offer.clone();
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    forged.egress =
        Some(Signed::sign(offer.egress.as_ref().unwrap().statement.clone(), &key).unwrap());
    assert_eq!(
        alice.endpoint.admit(forged).await.unwrap_err().outcome(),
        Outcome::SignatureInvalid
    );
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().devices,
        BTreeSet::from([alice.device])
    );
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    bob.endpoint
        .accept_welcome(alice.endpoint.welcome(pending).await.unwrap())
        .await
        .unwrap();
    let inventory = alice.endpoint.space_inventories(space).await.unwrap();
    assert_eq!(
        inventory
            .plaintext
            .members
            .iter()
            .find(|d| d.device == bob.device)
            .unwrap()
            .freshness,
        rtk_labels::inventory::DeclarationFreshness::Current
    );
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_key_observations_require_a_live_role_at_a_fresh_witnessed_head() {
    let _serial = SERIAL.lock().await;
    let clock = rtk_env::ManualClock::new(Timestamp::from_millis(
        DurationMs::from_days(20_000).as_millis(),
    ));
    let pki = Pki::new(Arc::new(clock.clone()));
    let mut member = Member::enroll(&pki, 10841, PrincipalKind::Human).await;
    let identity = member.endpoint.identity().await.unwrap();
    let key = identity
        .credential
        .statement
        .controller_set
        .as_ref()
        .unwrap()
        .keys()[0]
        .id()
        .unwrap();
    assert!(!member.endpoint.key_binding_kt_is_live(key).await.unwrap());
    let binding = rtk_kt::ExternalKeyRoleBinding {
        key_fingerprint: key.as_bytes().to_vec(),
        role: "controller".into(),
        kt_position: member.facts.kt[0].lookup.head.size + 1,
        valid_from: pki.now(),
        expires_at: Some(pki.now().saturating_add(DurationMs::from_days(1))),
        revoked_at: None,
        compromised_since: None,
    };
    let proof = pki.kt_with_attributes(
        identity.certificate.statement.clone(),
        vec![rtk_kt::KtAttribute::ExternalKeyRole(binding.clone())],
    );
    let next = proof.lookup.head.size + 1;
    member.facts.kt.push(proof);
    member
        .endpoint
        .record_principal(member.facts.clone())
        .await
        .unwrap();
    assert!(member.endpoint.key_binding_kt_is_live(key).await.unwrap());
    let fresh = pki.now();
    clock.advance(DurationMs::from_hours(2));
    assert!(
        !member.endpoint.key_binding_kt_is_live(key).await.unwrap(),
        "a stale head cannot establish the role"
    );
    clock.set(fresh);
    let mut revoked = binding;
    revoked.revoked_at = Some(next);
    member.facts.kt.push(pki.kt_with_attributes(
        identity.certificate.statement,
        vec![rtk_kt::KtAttribute::ExternalKeyRole(revoked)],
    ));
    member
        .endpoint
        .record_principal(member.facts.clone())
        .await
        .unwrap();
    assert!(
        !member.endpoint.key_binding_kt_is_live(key).await.unwrap(),
        "a current revocation wins over an earlier live binding"
    );
}
