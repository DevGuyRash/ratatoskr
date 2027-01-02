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
use rtk_proto::{Audience, DisclosedObject, DisclosurePath, PrincipalKind, RecipientClass, Signed};
use rtk_sdk::{BrokerClient, EffectRunner, ExternalSystem, RequestSpec, SpaceKind};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, Timestamp, WakeLevel};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};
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
fn diagnostics() -> Destination {
    let mut d = Destination {
        kind: DestinationKind::Telemetry,
        ..destination(rtk_env::log::NOTICE)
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
fn attest(
    pki: &Pki,
    managed: &EgressDeclaration,
) -> Signed<rtk_labels::inventory::OrgEgressAttestation> {
    Signed::sign(
        rtk_labels::inventory::OrgEgressAttestation {
            org: pki.org,
            org_managed_policy: true,
            declaration_digest: rtk_proto::tagged_digest("ratatoskr.egress-declaration", managed)
                .unwrap(),
        },
        &pki.root,
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_declarations_follow_the_sequenced_policy_and_report_refusals() {
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10803, PrincipalKind::Human).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let allowed = destination("approved model");
    let denied = destination("removed model");
    // All drafts are made offline at generation one. Only the first changes policy.
    let (policy, _) = alice
        .endpoint
        .change_space_policy(
            space,
            Generation(1),
            rtk_sdk::space_management::PolicyChange {
                labels: Some(SpaceLabelPolicy {
                    approved_destinations: Some(BTreeSet::from([allowed.id, diagnostics().id])),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let refused = alice
        .endpoint
        .publish_egress_declaration(declaration(&alice, space, vec![denied]).await, None)
        .await
        .unwrap();
    let mut managed = declaration(&alice, space, vec![allowed.clone()]).await;
    let incomplete = attest(&pki, &managed);
    assert_eq!(
        alice
            .endpoint
            .publish_egress_declaration(managed.clone(), Some(incomplete))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    managed.destinations.push(diagnostics());
    let attestation = attest(&pki, &managed);
    let expired = alice
        .endpoint
        .publish_egress_declaration(managed, Some(attestation))
        .await
        .unwrap();
    let accepted = alice
        .endpoint
        .publish_egress_declaration(
            declaration(&alice, space, vec![allowed.clone()]).await,
            None,
        )
        .await
        .unwrap();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    a.wait_accepted(policy, WAIT).await.unwrap();
    assert_eq!(
        a.wait_accepted(refused, WAIT).await.unwrap_err().outcome(),
        Outcome::NotAdmitted
    );
    assert_eq!(
        a.wait_accepted(expired, WAIT).await.unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
    let seq = a.wait_accepted(accepted, WAIT).await.unwrap();
    let inventory = alice.endpoint.space_inventories(space).await.unwrap();
    assert_eq!(inventory.declarations.len(), 1);
    let (published, signed) = &inventory.declarations[0];
    assert_eq!(*published, seq);
    assert_eq!(signed.statement.policy_generation, Generation(2));
    assert_eq!(
        signed.statement.destinations,
        [allowed.clone(), diagnostics()]
    );
    alice
        .endpoint
        .authorize_egress_destination(space, allowed.id)
        .await
        .unwrap();
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewing_an_older_draft_preserves_the_later_declaration() {
    queued_order(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_prepares_renewed_and_later_declarations_in_order() {
    queued_order(true).await;
}

async fn queued_order(bundle: bool) {
    let _serial = SERIAL.lock().await;
    let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10805, PrincipalKind::Human).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let mut first = declaration(&alice, space, vec![destination("old provider")]).await;
    first.refresh_interval = DurationMs::from_secs(2);
    let first = alice
        .endpoint
        .publish_egress_declaration(first, None)
        .await
        .unwrap();
    clock.advance(DurationMs::from_secs(1));
    let latest = destination("current provider");
    let second = declaration(&alice, space, vec![latest.clone(), diagnostics()]).await;
    let managed = bundle.then(|| (second.clone(), attest(&pki, &second)));
    let second = alice
        .endpoint
        .publish_egress_declaration(second, None)
        .await
        .unwrap();
    clock.advance(DurationMs::from_secs(2));
    if let Some((managed, signature)) = managed {
        // Prepare both before either has a broker sequence.
        let exported = common::exported_messages(&alice, space).await;
        let ids: Vec<_> = exported
            .iter()
            .map(|send| send.header.statement.idempotency_key.0)
            .collect();
        assert_eq!(ids, [first.0, second.0]);

        // A second export sees an already sealed prefix. A co-signature obtained
        // before that renewal cannot follow it under a new issue time.
        let stale = alice
            .endpoint
            .publish_egress_declaration(managed, Some(signature))
            .await
            .unwrap();
        let again = common::exported_messages(&alice, space).await;
        assert_eq!(again, exported);
        assert_eq!(
            alice.endpoint.outbox_status(stale).await.unwrap(),
            rtk_sdk::OutboxStatus::Failed(Outcome::PolicyInputStale)
        );
    }
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    a.wait_accepted(first, WAIT).await.unwrap();
    let result = a.wait_accepted(second, WAIT).await;
    let inventory = alice.endpoint.space_inventories(space).await.unwrap();
    a.close().await;
    let seq = result.unwrap();
    assert_eq!(inventory.declarations.len(), 1);
    let (published, signed) = &inventory.declarations[0];
    assert_eq!(*published, seq);
    assert_eq!(signed.statement.destinations, [latest, diagnostics()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_list_edits_reach_a_peer_without_losing_additions_or_removals() {
    incremental_edits(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edits_after_bundle_export_keep_the_sealed_list_changes() {
    incremental_edits(true).await;
}

async fn incremental_edits(export: bool) {
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10806, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 10807, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let sdk = &alice.endpoint;
    let a = BrokerClient::start(sdk.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = sdk
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let item = |name: &str, kind| {
        let mut d = destination(name);
        d.kind = kind;
        d.id = d.expected_id().unwrap();
        d
    };
    let notify = |name: &str| {
        item(
            name,
            DestinationKind::Notify {
                platform: "mail".into(),
                event_types: BTreeSet::from(["message".into()]),
            },
        )
    };
    let old = notify("old notices");
    let hook = item("old hook", DestinationKind::EgressWebhook);
    let retained = destination("retained model");
    let retired = item("old extension", DestinationKind::FetchService);
    let retired_id = retired.id;
    let seed = declaration(
        &alice,
        space,
        vec![old.clone(), hook.clone(), retained.clone(), retired],
    )
    .await;
    let id = sdk.publish_egress_declaration(seed, None).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    a.close().await;

    let first = notify("first notices");
    let second = notify("second notices");
    let bridge = item(
        "new bridge",
        DestinationKind::Bridge {
            platform: "chat".into(),
            mode: rtk_proto::BridgeMode::Mirror,
        },
    );
    let mut edits = vec![
        sdk.publish_notify_destination(space, first.clone(), false)
            .await
            .unwrap(),
        sdk.publish_notify_destination(space, second.clone(), false)
            .await
            .unwrap(),
        sdk.publish_notify_destination(space, old, true)
            .await
            .unwrap(),
        sdk.publish_bridge_destination(space, hook, true)
            .await
            .unwrap(),
    ];
    if export {
        let sealed = common::exported_messages(&alice, space).await;
        assert!(edits.iter().all(|id| {
            sealed
                .iter()
                .any(|send| send.header.statement.idempotency_key.0 == id.0)
        }));
    }
    let class = rtk_types::DelegateClass::D2;
    let delegate = sdk
        .publish_delegate(space, rtk_types::PrincipalId::from_bytes([81; 16]), class)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        sdk.publish_delegate(space, rtk_types::PrincipalId::from_bytes([81; 16]), class)
            .await
            .unwrap(),
        Some(delegate)
    );
    edits.push(delegate);
    edits.push(
        sdk.publish_bridge_destination(space, bridge.clone(), false)
            .await
            .unwrap(),
    );
    let extension = item("extension", DestinationKind::FetchService);
    edits.push(
        sdk.update_egress_destinations(space, vec![retired_id], vec![extension.clone()], None)
            .await
            .unwrap(),
    );
    edits.push(sdk.declare_backup(space, true).await.unwrap());
    let refresh = sdk.refresh_egress_declaration(space).await.unwrap();
    if export {
        let sealed = common::exported_messages(&alice, space).await;
        assert!(
            sealed
                .iter()
                .any(|send| send.header.statement.idempotency_key.0 == refresh.0)
        );
    }
    assert_eq!(
        sdk.authorize_egress_destination(space, first.id)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let a = BrokerClient::start(sdk.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    for id in edits {
        a.wait_accepted(id, WAIT).await.unwrap();
    }
    let seq = a.wait_accepted(refresh, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let seen = bob.endpoint.space_inventories(space).await.unwrap();
    assert_eq!(seen.exported.live.get("notify registration"), Some(&2));
    assert_eq!(seen.exported.live.get("bridge registration"), Some(&1));
    assert!(!seen.exported.live.contains_key("egress webhook"));
    let (at, signed) = seen
        .declarations
        .iter()
        .find(|(_, d)| d.statement.device == alice.device)
        .unwrap();
    assert_eq!(*at, seq);
    let d = &signed.statement;
    assert!(d.user_backup && d.backup_includes_custodian_keys);
    assert_eq!(d.destinations.len(), 7);
    for expected in [retained, first, second, bridge, extension, diagnostics()] {
        assert!(d.destinations.contains(&expected));
    }
    assert!(
        d.destinations
            .iter()
            .any(|held| held.kind == DestinationKind::Delegate { class })
    );
    assert_eq!(
        sdk.publish_delegate(space, rtk_types::PrincipalId::from_bytes([81; 16]), class)
            .await
            .unwrap(),
        None
    );
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_declaration_is_renewed_once_and_then_ages_by_its_own_interval() {
    use rtk_labels::inventory::DeclarationFreshness::{Current, Stale};
    let _serial = SERIAL.lock().await;
    let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10804, PrincipalKind::Human).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let model = destination("local model");
    let mut draft = declaration(&alice, space, vec![model.clone()]).await;
    draft.refresh_interval = DurationMs::from_secs(2);
    let id = alice
        .endpoint
        .publish_egress_declaration(draft, None)
        .await
        .unwrap();
    clock.advance(DurationMs::from_secs(3));
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    clock.advance(DurationMs::from_secs(2));
    assert_eq!(
        alice
            .endpoint
            .space_inventories(space)
            .await
            .unwrap()
            .plaintext
            .members[0]
            .freshness,
        Current
    );
    clock.advance(DurationMs::from_secs(1));
    assert_eq!(
        alice
            .endpoint
            .space_inventories(space)
            .await
            .unwrap()
            .plaintext
            .members[0]
            .freshness,
        Stale
    );
    assert_eq!(
        alice
            .endpoint
            .authorize_egress_destination(space, model.id)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    let refresh = alice
        .endpoint
        .refresh_egress_declaration(space)
        .await
        .unwrap();
    a.wait_accepted(refresh, WAIT).await.unwrap();
    alice
        .endpoint
        .authorize_egress_destination(space, model.id)
        .await
        .unwrap();
    a.close().await;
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
        .reattest_admission(space, bob.device, None)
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
struct DisclosingSystem {
    inner: rtk_sdk::HttpSystem,
    ledger: Arc<Mutex<Option<rtk_proto::LedgerId>>>,
    database: std::path::PathBuf,
    snapshot: Arc<Mutex<Option<Vec<u8>>>>,
    host: bool,
}
impl ExternalSystem for DisclosingSystem {
    fn declaration(&self) -> rtk_sdk::ExternalDeclaration {
        self.inner.declaration()
    }
    fn target(&self) -> &str {
        self.inner.target()
    }
    fn disclosure(&self) -> Option<rtk_sdk::Disclosure> {
        Some(rtk_sdk::Disclosure {
            object: DisclosedObject::Space,
            path: DisclosurePath::Webhook,
            recipient_class: RecipientClass::NamedSink,
            host_operated: self.host,
            expiry: None,
        })
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        *self.ledger.lock().unwrap() = permit.disclosure;
        *self.snapshot.lock().unwrap() = Some(std::fs::read(&self.database).unwrap());
        self.inner.call(permit, op, args).await
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        self.inner.lookup(permit).await
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn durable_detail_rewrap_precedes_key_destruction_and_restart_keeps_structural_evidence() {
    let _serial = SERIAL.lock().await;
    let start = rtk_env::Clock::now(&rtk_env::SystemClock);
    let clock = rtk_env::ManualClock::new(start);
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10821, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 10822, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = common::direct_space(&pki, &alice, &a, &bob).await;
    let authority = alice
        .endpoint
        .publish_authority(
            space,
            bob.principal,
            rtk_sdk::AuthorityRules {
                host_exports: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seq = a.wait_accepted(authority, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    bob.endpoint
        .configure_operational_defaults(rtk_types::OperationalDefaults {
            ledger_detail_retention: DurationMs::from_secs(10),
            ..Default::default()
        })
        .await
        .unwrap();
    let info = alice.endpoint.space_info(space).await.unwrap();
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            BTreeSet::from([Right::new(common::NOTIFY_E3).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread: info.main_thread,
            op: common::NOTIFY_E3.into(),
            args: rtk_codec::to_vec(&7u32).unwrap(),
            capability,
            deadline: start.saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: BTreeSet::from([bob.principal]),
        })
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|m| m.message.seq == seq)
    })
    .await;
    let runner = EffectRunner::new(bob.endpoint.clone());
    runner
        .claim(&b, space, request, Generation(1))
        .await
        .unwrap();
    let ca = rtk_testkit::TestCa::new();
    let fake =
        rtk_testkit::ExternalFake::start(&ca, rtk_testkit::ExternalMode::NonConforming).await;
    let target = rtk_sdk::EffectTarget {
        effect_url: fake.effect_url(),
        lookup_url: None,
        declaration: rtk_sdk::ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: false,
        },
    };
    let capture = Arc::new(Mutex::new(None));
    let snapshot = Arc::new(Mutex::new(None));
    let system = DisclosingSystem {
        inner: rtk_sdk::HttpSystem::new(
            common::loopback_network(
                &ca,
                pki.clock.clone(),
                &[common::port_of(&fake.effect_url())],
            ),
            rtk_net::Limits::default(),
            target,
        ),
        ledger: capture.clone(),
        database: bob.db.clone(),
        snapshot: snapshot.clone(),
        host: true,
    };
    rtk_env::failpoints::set(
        "ledger.retention.after_rewrap",
        rtk_env::failpoints::Action::Error,
    );
    assert!(matches!(
        runner.run(&b, space, request, &system).await.unwrap(),
        rtk_sdk::EffectOutcome::Done { .. }
    ));
    assert!(bob.endpoint.maintain_disclosure_details().await.is_err());
    assert!(bob.endpoint.disclosure_retirement_overdue());
    assert!(matches!(
        runner.run(&b, space, request, &system).await.unwrap(),
        rtk_sdk::EffectOutcome::Done { .. }
    ));
    assert_eq!(
        fake.counts().requests,
        1,
        "cleanup failure must neither hide durable success nor repeat the external call"
    );
    let id = capture
        .lock()
        .unwrap()
        .expect("effect ran after its disclosure was durable");
    let name = format!(
        "rtk-sdk.ledger-entry.{}",
        id.as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    assert!(
        bob.keystore.agreement_key(&name).unwrap().is_some(),
        "a failed post-commit boundary must leave the independent unwrap key until retry"
    );
    b.close().await;
    rtk_env::failpoints::remove("ledger.retention.after_rewrap");
    bob.endpoint.maintain_disclosure_details().await.unwrap();
    assert!(!bob.endpoint.disclosure_retirement_overdue());
    bob.reopen(&pki).await;
    assert!(matches!(
        bob.endpoint.disclosure_detail(space, id).await.unwrap(),
        rtk_labels::ledger::DetailView::Full(_)
    ));
    assert!(
        bob.keystore.agreement_key(&name).unwrap().is_none(),
        "durably rewrapped keys must lose their independent unwrap key"
    );
    let explain = rtk_explain::explain::Target::Disclosure(id);
    let detail = bob
        .endpoint
        .explain_metadata(explain.clone())
        .await
        .unwrap();
    assert!(
        matches!(detail.detail(), Some(rtk_explain::explain::Item::Disclosure(report))
        if matches!(report.destination, rtk_labels::ledger::DetailView::Full(_)))
    );
    let before = bob.endpoint.space_inventories(space).await.unwrap();
    assert_eq!(before.exported.host_readable_disclosures, 1);
    let cohort = start.saturating_add(DurationMs::from_secs(10)).as_millis()
        / DurationMs::from_days(1).as_millis();
    let cohort_name = format!("rtk-sdk.ledger-cohort.{cohort}");
    assert!(bob.keystore.agreement_key(&cohort_name).unwrap().is_some());
    clock.set(Timestamp::from_millis(
        (cohort + 1) * DurationMs::from_days(1).as_millis(),
    ));
    rtk_env::failpoints::set(
        "ledger.retention.before_destroy",
        rtk_env::failpoints::Action::Error,
    );
    assert!(bob.endpoint.maintain_disclosure_details().await.is_err());
    assert!(
        bob.keystore.agreement_key(&cohort_name).unwrap().is_some(),
        "the destruction marker commits before the cohort key is removed"
    );
    rtk_env::failpoints::remove("ledger.retention.before_destroy");
    bob.reopen(&pki).await;
    assert!(matches!(
        bob.endpoint.disclosure_detail(space, id).await.unwrap(),
        rtk_labels::ledger::DetailView::Reduced
    ));
    let detail = bob.endpoint.explain_metadata(explain).await.unwrap();
    assert!(
        matches!(detail.detail(), Some(rtk_explain::explain::Item::Disclosure(report))
        if report.destination == rtk_labels::ledger::DetailView::Reduced)
    );
    assert!(bob.keystore.agreement_key(&cohort_name).unwrap().is_none());
    let after = bob.endpoint.space_inventories(space).await.unwrap();
    assert_eq!(after.history.exposures(), before.history.exposures());
    assert_eq!(after.exported.host_readable_disclosures, 1);
    assert_eq!(fake.counts().requests, 1);
    let old = snapshot
        .lock()
        .unwrap()
        .clone()
        .expect("pre-call database snapshot");
    bob.restore(&pki, &old).await;
    assert_eq!(
        bob.endpoint
            .disclosures(space, None, 128)
            .await
            .unwrap()
            .len(),
        1,
        "old database wraps cannot make structural evidence unavailable"
    );
    broker.replay_evidence(&bob.endpoint, space).await;
    assert!(matches!(
        bob.endpoint.disclosure_detail(space, id).await.unwrap(),
        rtk_labels::ledger::DetailView::Reduced
    ));
    assert!(
        bob.keystore.agreement_key(&cohort_name).unwrap().is_none(),
        "restore must never recreate a destroyed cohort key"
    );
    a.close().await;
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
                    approved_destinations: Some(BTreeSet::from([allowed.id, diagnostics().id])),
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
    // A personal invitation predates this publication. The Welcome must include it.
    let published = alice
        .endpoint
        .publish_egress_declaration(
            declaration(&alice, space, vec![allowed.clone()]).await,
            None,
        )
        .await
        .unwrap();
    let published_at = a.wait_accepted(published, WAIT).await.unwrap();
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
    let list = |generation, approved| {
        Signed::sign(
            rtk_sdk::OrgDestinations {
                org: pki.org,
                generation: Generation(generation),
                approved,
            },
            &pki.root,
        )
        .unwrap()
    };
    let deny = list(1, BTreeSet::new());
    alice
        .endpoint
        .install_org_destinations(deny.clone())
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .admit(offer.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    assert_eq!(alice.endpoint.space_info(space).await.unwrap().epoch, 0);
    alice
        .endpoint
        .install_org_destinations(list(
            2,
            BTreeSet::from([destination("approved local model").id, diagnostics().id]),
        ))
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .install_org_destinations(deny)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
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
    let joined = bob.endpoint.space_inventories(space).await.unwrap();
    assert_eq!(joined.declarations.len(), 2);
    assert!(
        joined
            .declarations
            .iter()
            .any(|(seq, d)| *seq == published_at && d.statement.device == alice.device)
    );
    let own = inventory
        .declarations
        .iter()
        .find(|(_, d)| d.statement.device == bob.device)
        .unwrap();
    assert!(joined.declarations.contains(own));
    assert!(
        joined
            .plaintext
            .members
            .iter()
            .all(|m| m.freshness == rtk_labels::inventory::DeclarationFreshness::Current)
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

/// PRD §3.9/§17.3: a backwards wall-clock correction cannot hold a sequenced item in AHEAD.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clock_step_back_does_not_stall_sequenced_content() {
    let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10901, PrincipalKind::Human).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let info = alice.endpoint.space_info(space).await.unwrap();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    clock.advance(DurationMs::from_secs(60));
    let first = alice
        .endpoint
        .send_text(space, info.main_thread, "before correction".into())
        .await
        .unwrap();
    let first_seq = a.wait_accepted(first, WAIT).await.unwrap();
    clock.set(Timestamp::from_millis(pki.now().as_millis() - 30_000));
    let second = alice
        .endpoint
        .send_text(space, info.main_thread, "after correction".into())
        .await
        .unwrap();
    let second_seq = a.wait_accepted(second, WAIT).await.unwrap();
    assert!(second_seq > first_seq);
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().cursor,
        second_seq
    );
    a.close().await;
}

/// PRD §3.9/§17.3: an invitee behind the inviter within permitted skew can apply the Welcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lagging_joiner_can_accept_the_inviters_label_history() {
    let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10902, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 10903, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    // Postures precede both clocks; only the inviter's later history is ahead of the joiner.
    clock.advance(DurationMs::from_secs(60));
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let offer = match bob.endpoint.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&bob, space).await,
        other => panic!("unexpected decision: {other:?}"),
    };
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    clock.set(Timestamp::from_millis(pki.now().as_millis() - 30_000));
    bob.endpoint.accept_welcome(welcome).await.unwrap();
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    a.close().await;
}

struct HostSinkProbe {
    target: String,
    ambiguous: bool,
    calls: Mutex<Vec<rtk_sdk::EffectPermit>>,
}
impl ExternalSystem for HostSinkProbe {
    fn declaration(&self) -> rtk_sdk::ExternalDeclaration {
        rtk_sdk::ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: false,
        }
    }
    fn target(&self) -> &str {
        &self.target
    }
    fn disclosure(&self) -> Option<rtk_sdk::Disclosure> {
        Some(rtk_sdk::Disclosure {
            object: DisclosedObject::Space,
            path: DisclosurePath::Webhook,
            recipient_class: RecipientClass::NamedSink,
            host_operated: true,
            expiry: None,
        })
    }
    async fn call(&self, permit: &rtk_sdk::EffectPermit, _: &str, _: &[u8]) -> rtk_sdk::CallResult {
        self.calls.lock().unwrap().push(*permit);
        let response = rtk_sdk::ExternalResponse {
            status: None,
            body: vec![],
        };
        if self.ambiguous {
            rtk_sdk::CallResult::Ambiguous(response)
        } else {
            rtk_sdk::CallResult::Done(response)
        }
    }
    async fn lookup(&self, _: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        rtk_sdk::LookupAnswer::Unknown
    }
}
async fn host_sink_probe(target: String, unauthorized_retraction: bool) {
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10911, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 10912, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    assert!(
        !bob.endpoint
            .managed_policy(space)
            .await
            .unwrap()
            .rights
            .get(&bob.principal)
            .is_some_and(|rights| rights
                .iter()
                .any(|right| right.covers(&Right::new("reconcile").unwrap())))
    );
    let id = alice
        .endpoint
        .publish_authority(
            space,
            bob.principal,
            rtk_sdk::AuthorityRules {
                host_exports: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let info = alice.endpoint.space_info(space).await.unwrap();
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            BTreeSet::from([Right::new(common::NOTIFY_E3).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread: info.main_thread,
            op: common::NOTIFY_E3.into(),
            args: rtk_codec::to_vec(&7u32).unwrap(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: BTreeSet::from([bob.principal]),
        })
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|m| m.message.seq == seq)
    })
    .await;
    let runner = EffectRunner::new(bob.endpoint.clone());
    runner
        .claim(&b, space, request, Generation(1))
        .await
        .unwrap();
    let system = HostSinkProbe {
        target,
        ambiguous: unauthorized_retraction,
        calls: Mutex::new(vec![]),
    };
    let result = runner.run(&b, space, request, &system).await.unwrap();
    assert_eq!(system.calls.lock().unwrap().len(), 1);
    let permit = system.calls.lock().unwrap()[0];
    if unauthorized_retraction {
        assert!(matches!(
            result,
            rtk_sdk::EffectOutcome::OutcomeUnknown { .. }
        ));
        let before = bob.endpoint.space_inventories(space).await.unwrap();
        assert_eq!(before.exported.host_readable_disclosures, 1);
        let record = Signed::sign(
            rtk_proto::ReconciliationRecord {
                attempt_id: permit.attempt,
                effect_id: permit.effect,
                request_id: request,
                resolution: rtk_proto::Resolution::ConfirmedNotDone,
                reconciler: bob.device,
                time: pki.now(),
                ceremony: None,
                next_attempt_epoch: Some(1),
            },
            &bob.keystore
                .signing_key(rtk_sdk::DEVICE_KEY)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let event = rtk_proto::EvidenceEvent::Reconciliation(record);
        let mut entries = broker.evidence_entries(space).await;
        let previous = entries.last().unwrap().head();
        entries.push(
            rtk_proto::JournalEntry::after(
                &previous,
                previous.generation,
                event.dedup_key().unwrap(),
                rtk_codec::to_vec(&event).unwrap(),
            )
            .unwrap(),
        );
        let nonce = bob.endpoint.begin_evidence_replay(space).await.unwrap();
        let head = bob.endpoint.replay_evidence(space, entries).await.unwrap();
        bob.endpoint
            .finish_evidence_replay(
                Signed::sign(
                    rtk_sdk::EvidenceHead {
                        gaps: Default::default(),
                        space,
                        nonce,
                        head,
                        at: pki.now(),
                        claims: [(request, Generation(1))].into(),
                    },
                    &pki.broker,
                )
                .unwrap(),
                None,
            )
            .await
            .unwrap();
        let after = bob.endpoint.space_inventories(space).await.unwrap();
        assert_eq!(after.exported.host_readable_disclosures, 1);
        assert_eq!(after.history.exposures(), before.history.exposures());
    } else {
        assert!(matches!(result, rtk_sdk::EffectOutcome::Done { .. }));
        let detail = bob
            .endpoint
            .disclosure_detail(space, permit.disclosure.unwrap())
            .await
            .unwrap();
        let rtk_labels::ledger::DetailView::Full(detail) = detail else {
            panic!("sink detail must be retained")
        };
        assert_eq!(detail.identity, "https://sink.example");
        assert_eq!(detail.url, system.target);
    }
    a.close().await;
    b.close().await;
}
/// PRD §3.1/§3.5: an authenticated broker cannot give a member reconciliation authority.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unauthorized_reconciliation_cannot_retract_possible_exposure() {
    host_sink_probe("https://sink.example/hook".into(), true).await;
}
/// PRD §25 C1/§10.3: a permitted 1,500-character URL must reach the external call after PB1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_sink_url_does_not_strand_a_journaled_attempt() {
    host_sink_probe(format!("https://sink.example/{}", "x".repeat(1500)), false).await;
}

/// PRD §3.4 path 1/§3.8: undisclosed org enrollment cannot strengthen host confidentiality.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn org_managed_admission_conservatively_records_the_enrollment_path() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10921, PrincipalKind::Human).await;
    let bob = Member::enroll_org_managed(&pki, 10922).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let view = alice.endpoint.space_inventories(space).await.unwrap();
    let member = view
        .roster
        .members
        .iter()
        .find(|m| m.certificate.device == bob.device)
        .unwrap();
    assert!(!member.admission.enrollment_host_operated);
    assert!(
        alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .label_text
            .contains("enrollment (independence from host unknown)")
    );
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_ne!(
        info.label,
        rtk_types::ConfidentialityLabel::HostConfidential
    );
    assert!(
        info.label_text
            .contains(&format!("admitted by {} enrollment", pki.org))
    );
    assert!(
        view.history
            .ranges()
            .last()
            .unwrap()
            .decision
            .open_paths
            .iter()
            .any(|p| p.path == Some(rtk_labels::labels::DisclosurePath::FraudulentDevice))
    );
    a.close().await;
    b.close().await;
}

/// PRD §7.5: a member's own SC-1 claim cannot replace an expired org-signed posture.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsigned_custodian_class_cannot_suppress_the_sc3_reduction() {
    let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10923, PrincipalKind::Human).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let mut posture = alice
        .endpoint
        .posture(alice.device)
        .await
        .unwrap()
        .unwrap()
        .statement;
    posture.generation = Generation(2);
    posture.expires = pki.now().saturating_add(DurationMs::from_secs(1));
    alice
        .endpoint
        .record_posture(Signed::sign(posture, &pki.root).unwrap())
        .await
        .unwrap();
    let mut custodian = destination("self-declared custodian");
    custodian.kind = DestinationKind::SecretCustodian {
        class: rtk_types::CustodianClass::Sc1,
    };
    custodian.id = custodian.expected_id().unwrap();
    let id = alice
        .endpoint
        .publish_egress_declaration(declaration(&alice, space, vec![custodian]).await, None)
        .await
        .unwrap();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    clock.advance(DurationMs::from_secs(2));
    let inventory = alice.endpoint.space_inventories(space).await.unwrap();
    assert_eq!(
        inventory.roster.members[0].custodian_class,
        rtk_types::CustodianClass::Sc3
    );
    a.close().await;
}

/// PRD §3.5/§15.3: ordinary content advances the cursor without copying immutable ranges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_messages_do_not_append_full_label_history_snapshots() {
    let clock = Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = Pki::new(clock);
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10931, PrincipalKind::Human).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let info = alice.endpoint.space_info(space).await.unwrap();
    let rows = || {
        rusqlite::Connection::open(&alice.db)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM label_history WHERE space_id=?1",
                [space.as_bytes()],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
    };
    let before = rows();
    let ranges = alice
        .endpoint
        .space_inventories(space)
        .await
        .unwrap()
        .history
        .ranges()
        .to_vec();
    let mut last = info.cursor;
    for i in 0..60 {
        let id = alice
            .endpoint
            .send_text(space, info.main_thread, format!("ordinary content {i}"))
            .await
            .unwrap();
        last = a.wait_accepted(id, WAIT).await.unwrap();
    }
    let history = alice
        .endpoint
        .space_inventories(space)
        .await
        .unwrap()
        .history;
    assert_eq!(history.current_position().unwrap().seq, last);
    assert_eq!(history.ranges(), ranges);
    assert_eq!(
        rows(),
        before,
        "only changes to ranges or barriers need immutable rows"
    );
    a.close().await;
}

/// PRD §25 C1: enabling burns without a ceiling uses the configured operational ceiling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enabling_burns_uses_the_configured_ceiling() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10941, PrincipalKind::Human).await;
    alice
        .endpoint
        .configure_operational_defaults(rtk_types::OperationalDefaults {
            burn_ceiling: DurationMs::from_days(12),
            ..Default::default()
        })
        .await
        .unwrap();
    use rtk_sdk::space_management::{PolicyChange, RetentionOptions, TriggerKind};
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    for trigger in [
        TriggerKind::ViewOnce,
        TriggerKind::AfterAck,
        TriggerKind::OnOperationalClose,
        TriggerKind::OnDisputeClose,
    ] {
        let space = alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
            .await
            .unwrap();
        let (id, generation) = alice
            .endpoint
            .change_space_policy(
                space,
                Generation(1),
                PolicyChange {
                    retention: Some(
                        rtk_types::RetentionClass::new(DurationMs::ZERO, None).unwrap(),
                    ),
                    retention_options: Some(RetentionOptions {
                        allowed_triggers: BTreeSet::from([trigger]),
                        compact_tombstones: false,
                        force_mls_update: false,
                        reporting: false,
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let policy = alice.endpoint.managed_policy(space).await.unwrap();
        assert_eq!(
            policy.retention_ceiling,
            Some(DurationMs::from_days(12)),
            "{trigger:?}"
        );
        assert_eq!(
            policy.retention_options.unwrap().allowed_triggers,
            BTreeSet::from([trigger])
        );

        // No allowed trigger can silently turn the default ceiling into infinity.
        let floor = DurationMs::from_days(13);
        let change = |ceiling| PolicyChange {
            retention: Some(rtk_types::RetentionClass::new(floor, ceiling).unwrap()),
            ..Default::default()
        };
        let raised = alice
            .endpoint
            .change_space_policy(space, generation, change(None))
            .await;
        let refused = raised.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::BurnConflictsRetentionFloor);
        assert!(refused.explanation().unwrap().contains("ceiling"));
        let expected = Some(DurationMs::from_days(14));
        let (id, _) = alice
            .endpoint
            .change_space_policy(space, generation, change(expected))
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let policy = alice.endpoint.managed_policy(space).await.unwrap();
        assert_eq!(policy.retention_floor, floor);
        assert_eq!(policy.retention_ceiling, expected, "{trigger:?}");
    }
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn team_backup_growth_needs_a_new_confirmation_even_without_destination_ids() {
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 10981, PrincipalKind::Human).await;
    let peer = Member::enroll(&pki, 10982, PrincipalKind::Human).await;
    introduce(&owner, &peer).await;
    let space = owner
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let a = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(peer.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    common::join(&pki, &owner, &a, &peer, space).await;
    let thread = peer.endpoint.space_info(space).await.unwrap().main_thread;
    let mut first = None;
    for keys in [false, true] {
        let mut change = declaration(&owner, space, vec![]).await;
        change.user_backup = true;
        change.backup_includes_custodian_keys = keys;
        let id = owner
            .endpoint
            .publish_egress_declaration(change, None)
            .await
            .unwrap();
        let seq = a.wait_accepted(id, WAIT).await.unwrap();
        eventually(&peer.endpoint, || async {
            peer.endpoint
                .space_inventories(space)
                .await
                .unwrap()
                .declarations
                .iter()
                .any(|(at, _)| *at == seq)
        })
        .await;
        let error = peer
            .endpoint
            .send_text(space, thread, "private".into())
            .await
            .unwrap_err();
        let rtk_sdk::SdkError::CeremonyRequired(proposal) = error else {
            panic!("expected a backup review, got {error}")
        };
        let shown = peer.endpoint.proposal(proposal).await.unwrap();
        assert!(shown.text.contains(&owner.device.to_string()));
        assert!(
            shown
                .text
                .contains(if keys { "custodian" } else { "backup" })
        );
        assert_ne!(first.replace(proposal), Some(proposal));
    }
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_checks_a_peer_destination_against_current_operator_policy() {
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 10983, PrincipalKind::Human).await;
    let peer = Member::enroll(&pki, 10984, PrincipalKind::Agent).await;
    introduce(&owner, &peer).await;
    let space = owner
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let a = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(peer.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    common::join(&pki, &owner, &a, &peer, space).await;
    let thread = peer.endpoint.space_info(space).await.unwrap().main_thread;
    let change = declaration(&owner, space, vec![destination("new provider")]).await;
    let id = owner
        .endpoint
        .publish_egress_declaration(change, None)
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&peer.endpoint, || async {
        !peer.endpoint.egress_growth(space).await.unwrap().is_empty()
    })
    .await;
    assert_eq!(
        peer.endpoint
            .send_text(space, thread, "private".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let mut policy = peer
        .endpoint
        .agent_policy()
        .await
        .unwrap()
        .unwrap_or_default();
    policy
        .approved_destinations
        .insert(rtk_env::log::NOTICE.into());
    peer.endpoint
        .set_agent_policy(policy.clone())
        .await
        .unwrap();
    assert_eq!(
        peer.endpoint
            .send_text(space, thread, "provider still unapproved".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    policy.approved_destinations.insert("new provider".into());
    peer.endpoint.set_agent_policy(policy).await.unwrap();
    let id = peer
        .endpoint
        .send_text(space, thread, "approved".into())
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    a.close().await;
    b.close().await;
}

fn refuse_posture(subject: rtk_proto::ConsentSubject) -> rtk_proto::ConsentRule {
    common::consent::rule(
        subject,
        rtk_proto::ConsentAction::SpacePosture,
        rtk_proto::ConsentDecision::Deny,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn personal_posture_distinguishes_notify_permission_from_a_peer_registration() {
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 10985, PrincipalKind::Human).await;
    let peer = Member::enroll_with_rule(
        &pki,
        10986,
        PrincipalKind::Human,
        refuse_posture(serde_json::from_value("peer-notify".into()).unwrap()),
    )
    .await;
    let strict = Member::enroll_with_rule(
        &pki,
        10987,
        PrincipalKind::Human,
        refuse_posture(serde_json::from_value("notify-allowed".into()).unwrap()),
    )
    .await;
    introduce(&owner, &peer).await;
    introduce(&owner, &strict).await;
    let space = owner
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let a = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(peer.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let invitation = owner
        .endpoint
        .invite(space, strict.principal)
        .await
        .unwrap();
    assert!(invitation.statement.policy.policy.notify_allowed);
    assert!(matches!(
        strict
            .endpoint
            .consider_invitation(invitation)
            .await
            .unwrap(),
        rtk_sdk::JoinDecision::Declined
    ));
    common::join(&pki, &owner, &a, &peer, space).await;
    let thread = peer.endpoint.space_info(space).await.unwrap().main_thread;
    let first = peer
        .endpoint
        .send_text(space, thread, "before".into())
        .await
        .unwrap();
    b.wait_accepted(first, WAIT).await.unwrap();
    let mut notify = destination("alerts");
    notify.kind = DestinationKind::Notify {
        platform: "email".into(),
        event_types: BTreeSet::from(["reply".into()]),
    };
    notify.id = notify.expected_id().unwrap();
    let change = declaration(&owner, space, vec![notify]).await;
    let id = owner
        .endpoint
        .publish_egress_declaration(change, None)
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&peer.endpoint, || async {
        !peer.endpoint.egress_growth(space).await.unwrap().is_empty()
    })
    .await;
    assert!(matches!(
        peer.endpoint.send_text(space, thread, "after".into()).await,
        Err(rtk_sdk::SdkError::Outcome(Outcome::PolicyDenied))
    ));
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn personal_posture_rechecks_an_existing_peer_without_any_growth() {
    let _serial = SERIAL.lock().await;
    for (seed, enforcement) in [(10988, false), (10990, true)] {
        existing_peer(seed, enforcement).await;
    }
}

async fn existing_peer(seed: u64, enforcement: bool) {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let peer = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    introduce(&owner, &peer).await;
    let space = owner
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let a = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(peer.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    common::join(&pki, &owner, &a, &peer, space).await;
    let thread = peer.endpoint.space_info(space).await.unwrap().main_thread;
    let first = peer
        .endpoint
        .send_text(space, thread, "before".into())
        .await
        .unwrap();
    b.wait_accepted(first, WAIT).await.unwrap();
    let mut next = common::consent::manifest(&peer).await;
    next.base_version = Some(next.version);
    next.version += 1;
    let condition = if enforcement {
        rtk_proto::ConsentSubject::PeerBelow(rtk_types::EnforcementClass::X1)
    } else {
        rtk_proto::ConsentSubject::Principal(owner.principal)
    };
    next.rules.push(refuse_posture(condition));
    peer.endpoint.narrow_consent(next).await.unwrap();
    assert_eq!(
        peer.endpoint
            .send_text(space, thread, "after".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    a.close().await;
    b.close().await;
}

/// §7.5: a device declares that it keeps plaintext on its disk for as long as a declared recipient
/// does, and after the last of them only if it says so for a reason of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_recipient_that_keeps_plaintext_takes_that_declaration_with_it() {
    use rtk_labels::inventory::DestinationKind;
    let _serial = SERIAL.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 10823, PrincipalKind::Human).await;
    let sdk = &alice.endpoint;
    let space = sdk
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let client = BrokerClient::start(sdk.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let item = |name: &str, kind| {
        let mut item = destination(name);
        item.kind = kind;
        item.id = item.expected_id().unwrap();
        item
    };
    let extension = item("an extension", DestinationKind::PlaintextExtension);
    let other = item("another extension", DestinationKind::PlaintextExtension);
    let origin = item("https://api.example", DestinationKind::FetchService);
    let declared = async |edit: rtk_sdk::OutboxId| {
        let seq = client.wait_accepted(edit, WAIT).await.unwrap();
        eventually(sdk, || async {
            sdk.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        let seen = sdk.space_inventories(space).await.unwrap();
        let (at, signed) = seen
            .declarations
            .iter()
            .find(|(_, d)| d.statement.device == alice.device)
            .unwrap();
        assert_eq!(*at, seq);
        // A development build writes contents to its log whatever is declared.
        signed.statement.persists_plaintext_to_disk && !rtk_env::log::DEVELOPMENT
    };
    let edit = async |removed: &[&Destination], added: &[&Destination], persisting| {
        let edit = sdk
            .update_egress_destinations(
                space,
                removed.iter().map(|d| d.id).collect(),
                added.iter().map(|&d| d.clone()).collect(),
                persisting,
            )
            .await
            .unwrap();
        declared(edit).await
    };
    let keeps = !rtk_env::log::DEVELOPMENT;
    assert_eq!(
        edit(&[], &[&extension, &origin], Some(extension.id)).await,
        keeps
    );
    assert_eq!(edit(&[], &[&other], Some(other.id)).await, keeps);
    assert_eq!(edit(&[&extension], &[], None).await, keeps, "one is left");
    assert!(!edit(&[&other], &[], None).await, "neither is left");

    // What this device says of itself is not an extension's to take back.
    let own = declaration(&alice, space, vec![origin.clone()]).await;
    assert!(own.persists_plaintext_to_disk);
    let own = sdk.publish_egress_declaration(own, None).await.unwrap();
    assert_eq!(declared(own).await, keeps);
    assert_eq!(edit(&[], &[&extension], Some(extension.id)).await, keeps);
    assert_eq!(edit(&[&extension], &[], None).await, keeps);
}
