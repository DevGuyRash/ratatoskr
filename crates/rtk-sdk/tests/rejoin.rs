//! Recovery and safe rejoin (§4.6): an endpoint restored from a disk snapshot finds its key
//! store's monotonic counter ahead of its database, discards and never uses its restored MLS
//! state, rejoins with a fresh leaf (Remove(old) + Add(new) by an `invite` holder, consent-gated
//! like any admission), and starts no E2/E3 work until its feeds are resynchronized. A restore
//! that took the key store back too is caught by the endpoint's own messages coming back from
//! the broker; a view recorded after the snapshot is never usable again.

mod common;

use common::{Member, WAIT, direct_space, eventually, introduce};
use rtk_proto::{DispatchPayload, HeaderBurnClass, Payload, PrincipalKind, TextPayload};
use rtk_sdk::{BrokerClient, Compose, InboxState, SdkError, SpaceKind, SpaceState, StartupState};
use rtk_types::{BurnClass, BurnTrigger, DurationMs, HasOutcome, Outcome};

/// §4.6 step 2: before anything is spent, the custodian hears of the restoration from the endpoint
/// that found it, and from no other.
#[cfg(feature = "secret-driver")]
async fn tells_its_custodian(restored: &rtk_sdk::Endpoint, other: &rtk_sdk::Endpoint) {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    #[derive(Default)]
    struct Heard(std::sync::Mutex<Vec<rtk_types::Timestamp>>);
    impl rtk_sdk::secret_driver::Gate for Heard {
        async fn ask(&self, call: GateCall) -> rtk_sdk::Result<GateAnswer> {
            let GateCall::EndpointRestored { at } = call else {
                panic!("only the restoration is told");
            };
            self.0.lock().unwrap().push(at);
            Ok(GateAnswer::Done)
        }
    }
    let gate = Heard::default();
    rtk_sdk::secret_driver::tell_of_restore(other, &gate)
        .await
        .unwrap();
    rtk_sdk::secret_driver::tell_of_restore(restored, &gate)
        .await
        .unwrap();
    let found = restored.rejoin_state().await.unwrap().detected_at.unwrap();
    assert_eq!(*gate.0.lock().unwrap(), [found]);
}

/// PRD §4.6: a queued normal write must not mix an old local generation with a new
/// hardware counter during startup comparison. The one-worker pool fixes the ordering.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_comparison_and_a_queued_normal_write_use_one_local_snapshot() {
    use rtk_env::Clock;
    use std::{
        num::NonZeroUsize,
        sync::{Arc, Mutex},
    };
    struct Gate {
        entered: tokio::sync::oneshot::Sender<()>,
        resume: std::sync::mpsc::Receiver<()>,
    }
    struct GatedClock {
        now: rtk_env::ManualClock,
        gate: Mutex<Option<Gate>>,
    }
    impl Clock for GatedClock {
        fn now(&self) -> rtk_types::Timestamp {
            let gate = self.gate.lock().unwrap().take();
            if let Some(gate) = gate {
                gate.entered.send(()).unwrap();
                gate.resume
                    .recv_timeout(std::time::Duration::from_secs(30))
                    .unwrap();
            }
            self.now.now()
        }
    }
    let clock = Arc::new(GatedClock {
        now: rtk_env::ManualClock::new(rtk_env::SystemClock.now()),
        gate: Mutex::new(None),
    });
    let mut pki = common::Pki::new(clock.clone());
    pki.pool = Arc::new(
        rtk_crypto::ComputePool::new(
            NonZeroUsize::new(1).unwrap(),
            NonZeroUsize::new(512).unwrap(),
        )
        .unwrap(),
    );
    let member = Member::enroll(&pki, 3973, PrincipalKind::Human).await;
    let broker = pki.sqlite_broker();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let outbox = member
        .endpoint
        .send_text(space, thread, "concurrent deletion".into())
        .await
        .unwrap();
    client.wait_accepted(outbox, WAIT).await.unwrap();
    let target = member.endpoint.sent_ref(outbox).await.unwrap();
    client.close().await;
    let challenge = member.endpoint.startup_challenge().await.unwrap();
    let evidence = rtk_proto::Signed::sign(
        rtk_sdk::StartupEvidence {
            device: member.device,
            nonce: challenge.nonce,
            generation: challenge.local.statement.generation,
            at: pki.now(),
            epochs: challenge
                .local
                .statement
                .epochs
                .into_iter()
                .map(|(space, epoch)| rtk_sdk::EpochObservation {
                    space,
                    epoch,
                    queued_handshakes: 0,
                })
                .collect(),
        },
        &pki.broker,
    )
    .unwrap();
    let (entered, paused) = tokio::sync::oneshot::channel();
    let (resume, resumed) = std::sync::mpsc::channel();
    *clock.gate.lock().unwrap() = Some(Gate {
        entered,
        resume: resumed,
    });
    let comparison = member.endpoint.synchronize_startup(evidence, vec![]);
    tokio::pin!(comparison);
    assert!(futures::poll!(comparison.as_mut()).is_pending());
    tokio::time::timeout(WAIT, paused).await.unwrap().unwrap();
    let mutation = member.endpoint.burn_local(target);
    tokio::pin!(mutation);
    assert!(futures::poll!(mutation.as_mut()).is_pending());
    resume.send(()).unwrap();
    let (state, burned) = tokio::time::timeout(WAIT, async { tokio::join!(comparison, mutation) })
        .await
        .unwrap();
    assert_eq!(state.unwrap(), StartupState::Normal);
    burned.unwrap();
    assert_eq!(
        member.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Active
    );
}

#[tokio::test]
async fn startup_process_child() {
    let Some(dir) = std::env::var_os("RTK_SDK_PROCESS_FIXTURE") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let unlock = rtk_crypto::MachineKey::load_or_create(&dir.join("machine-key")).unwrap();
    let keys = rtk_crypto::FileKeyStore::open(
        &dir.join("keys"),
        rtk_crypto::Unlock::MachineKey(&unlock),
        &machine,
    )
    .unwrap();
    let pki = common::system_pki();
    let mut config = pki.config(std::sync::Arc::new(rtk_crypto::MemoryKeyStore::new()), 3972);
    config.keystore = std::sync::Arc::new(keys);
    let endpoint = rtk_sdk::Endpoint::open(
        rtk_store::EndpointStore::open(dir.join("endpoint.db")).unwrap(),
        config,
    )
    .await
    .unwrap();
    assert_eq!(endpoint.startup_state(), StartupState::Synchronizing);
    assert_eq!(
        endpoint
            .require_fresh_authority()
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    let challenge = endpoint.startup_challenge().await.unwrap();
    let evidence = rtk_proto::Signed::sign(
        rtk_sdk::StartupEvidence {
            device: endpoint.device(),
            nonce: challenge.nonce,
            generation: challenge.local.statement.generation + 1,
            at: pki.now(),
            epochs: challenge
                .local
                .statement
                .epochs
                .into_iter()
                .map(|(space, epoch)| rtk_sdk::EpochObservation {
                    space,
                    epoch,
                    queued_handshakes: 0,
                })
                .collect(),
        },
        &pki.broker,
    )
    .unwrap();
    assert_eq!(
        endpoint
            .synchronize_startup(evidence, Vec::new())
            .await
            .unwrap(),
        StartupState::Restored
    );
    for space in endpoint.spaces().await.unwrap() {
        let info = endpoint.space_info(space).await.unwrap();
        assert_eq!(info.state, SpaceState::Rejoining);
        assert!(info.devices.is_empty());
    }
}

#[tokio::test]
async fn a_new_process_rejects_a_whole_machine_snapshot_before_using_its_ratchet() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 3971, PrincipalKind::Human).await;
    member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
    let dir = common::process::snapshot(&member, pki.now());
    let output = common::process::child("startup_process_child", dir.path(), "none").await;
    assert!(
        output.status.success(),
        "child process failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn a_reopened_database_needs_fresh_signed_evidence_before_mls_can_run() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 3901, PrincipalKind::Human).await;
    let _space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
    let recorded = member.endpoint.device_state().await.unwrap().statement;
    let endpoint = rtk_sdk::Endpoint::open(
        rtk_store::EndpointStore::open(&member.db).unwrap(),
        pki.config(member.keystore.clone(), 3902),
    )
    .await
    .unwrap();
    assert_eq!(endpoint.startup_state(), StartupState::Synchronizing);
    assert_eq!(
        endpoint
            .require_fresh_authority()
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert!(
        endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Solo),
                rtk_sdk::SpaceKind::Solo
            )
            .await
            .is_err(),
        "uncompared state must never advance a ratchet"
    );
    let challenge = endpoint.startup_challenge().await.unwrap();
    let evidence = rtk_proto::Signed::sign(
        rtk_sdk::StartupEvidence {
            device: recorded.device,
            nonce: challenge.nonce,
            generation: recorded.generation,
            at: pki.now(),
            epochs: recorded
                .epochs
                .iter()
                .map(|(space, epoch)| rtk_sdk::EpochObservation {
                    space: *space,
                    epoch: *epoch,
                    queued_handshakes: 0,
                })
                .collect(),
        },
        &pki.broker,
    )
    .unwrap();
    assert_eq!(
        endpoint
            .synchronize_startup(evidence.clone(), Vec::new())
            .await
            .unwrap(),
        StartupState::Normal
    );
    assert!(
        endpoint
            .synchronize_startup(evidence, Vec::new())
            .await
            .is_err(),
        "a startup response is single-use"
    );
    endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
}

/// What a device did while it was offline puts it ahead of the broker's record, and it attaches again
/// all the same. A broker that lost what it once confirmed is still found out (§4.6).
#[tokio::test]
async fn work_done_offline_is_no_loss_of_the_brokers() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 14_471, PrincipalKind::Human).await;
    let open = async |seed| {
        let store = rtk_store::EndpointStore::open(&member.db).unwrap();
        let config = pki.config(member.keystore.clone(), seed);
        rtk_sdk::Endpoint::open(store, config).await.unwrap()
    };
    let compare = async |endpoint: &rtk_sdk::Endpoint, generation| {
        let state = endpoint.device_state().await.unwrap().statement;
        let epochs = state.epochs.into_iter();
        let evidence = rtk_sdk::StartupEvidence {
            device: state.device,
            nonce: endpoint.startup_challenge().await.unwrap().nonce,
            generation,
            at: pki.now(),
            epochs: epochs
                .map(|(space, epoch)| rtk_sdk::EpochObservation {
                    space,
                    epoch,
                    queued_handshakes: 0,
                })
                .collect(),
        };
        let evidence = rtk_proto::Signed::sign(evidence, &pki.broker).unwrap();
        let compared = endpoint.synchronize_startup(evidence, Vec::new()).await;
        compared.unwrap()
    };
    let generation = async |endpoint: &rtk_sdk::Endpoint| {
        let state = endpoint.device_state().await.unwrap();
        state.statement.generation
    };
    let endpoint = open(14_472).await;
    let known = generation(&endpoint).await;
    assert_eq!(compare(&endpoint, known).await, StartupState::Normal);
    // Something the broker hears nothing of moves the state on, as a commit or a backup does.
    let held = endpoint.posture(endpoint.device()).await.unwrap().unwrap();
    let mut posture = held.statement;
    posture.generation = rtk_types::Generation(posture.generation.0 + 1);
    let posture = rtk_proto::Signed::sign(posture, &pki.root).unwrap();
    endpoint.record_posture(posture).await.unwrap();
    assert!(generation(&endpoint).await > known);
    drop(endpoint);
    let endpoint = open(14_473).await;
    assert_eq!(compare(&endpoint, known).await, StartupState::Normal);
    drop(endpoint);
    let endpoint = open(14_474).await;
    let lost = compare(&endpoint, known - 1).await;
    assert_eq!(lost, StartupState::Synchronizing);
}

/// Every row of the startup comparison (§4.6 step 1) that the broker's answer decides: what the
/// device did since the broker last confirmed its generation, against the broker's record of it,
/// the epochs its group is ahead in one of two spaces, and the commits that wait there. The space
/// is the later one compared, so that the first one's answer does not settle it.
#[tokio::test]
async fn an_older_copy_work_done_offline_and_a_lost_record_are_told_apart() {
    use StartupState::{Normal, Restored, Synchronizing};
    let pki = common::system_pki();
    let cases = [
        // (worked offline, record - confirmed, epochs behind, commits waiting)
        ((false, 0, 0, 0), Normal),
        ((false, 0, 2, 2), Normal),
        ((false, 0, 2, 1), Restored),
        ((false, 1, 0, 0), Restored),
        ((false, -1, 0, 0), Synchronizing),
        ((true, 0, 0, 0), Normal),
        ((true, 0, 2, 2), Normal),
        ((true, 0, 2, 1), Restored),
        ((true, -1, 0, 0), Synchronizing),
        ((true, -1, 2, 2), Synchronizing),
    ];
    for (index, (case, expected)) in (0_u64..).zip(cases) {
        let (offline, record, behind, waiting) = case;
        let seed = 14_500 + index * 10;
        let member = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        for _ in 0..2 {
            let solo = pki.template(rtk_policy::SpaceTemplate::Solo);
            let created = member.endpoint.create_space(solo, SpaceKind::Solo).await;
            created.unwrap();
        }
        let open = async |seed| {
            let store = rtk_store::EndpointStore::open(&member.db).unwrap();
            let config = pki.config(member.keystore.clone(), seed);
            rtk_sdk::Endpoint::open(store, config).await.unwrap()
        };
        let compare = async |endpoint: &rtk_sdk::Endpoint, generation, behind, waiting| {
            let state = endpoint.device_state().await.unwrap().statement;
            let mut epochs: Vec<_> = state
                .epochs
                .iter()
                .map(|(space, epoch)| rtk_sdk::EpochObservation {
                    space: *space,
                    epoch: *epoch,
                    queued_handshakes: 0,
                })
                .collect();
            assert_eq!(epochs.len(), 2);
            epochs[1].epoch += behind;
            epochs[1].queued_handshakes = waiting;
            let evidence = rtk_sdk::StartupEvidence {
                device: state.device,
                nonce: endpoint.startup_challenge().await.unwrap().nonce,
                generation,
                at: pki.now(),
                epochs,
            };
            let evidence = rtk_proto::Signed::sign(evidence, &pki.broker).unwrap();
            let compared = endpoint.synchronize_startup(evidence, Vec::new()).await;
            compared.unwrap()
        };
        let endpoint = open(seed + 1).await;
        let confirmed = endpoint.device_state().await.unwrap().statement.generation;
        assert_eq!(compare(&endpoint, confirmed, 0, 0).await, Normal);
        if offline {
            let held = endpoint.posture(endpoint.device()).await.unwrap().unwrap();
            let mut posture = held.statement;
            posture.generation = rtk_types::Generation(posture.generation.0 + 1);
            let posture = rtk_proto::Signed::sign(posture, &pki.root).unwrap();
            endpoint.record_posture(posture).await.unwrap();
            let own = endpoint.device_state().await.unwrap().statement.generation;
            assert!(own > confirmed);
        }
        drop(endpoint);
        let endpoint = open(seed + 2).await;
        let record = confirmed.checked_add_signed(record).unwrap();
        let state = compare(&endpoint, record, behind, waiting).await;
        assert_eq!(state, expected, "{case:?}");
    }
}

async fn restored_rejoin_case<P, J>(
    pki: &common::Pki,
    broker: &common::TestBroker<P, J>,
    deny_contact: bool,
    label_clock: Option<&rtk_env::ManualClock>,
    replay_host_assertion: bool,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let ca = rtk_testkit::TestCa::new();
    let port = broker.listen_wss(&ca).await;
    let network = common::loopback_network(&ca, pki.clock.clone(), &[port]);
    let destination = rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/")).unwrap();
    let connector = || {
        rtk_sdk::WssConnector::new(
            network.clone(),
            destination.clone(),
            rtk_net::Limits::default(),
        )
    };

    let alice = Member::enroll(pki, 121, PrincipalKind::Human).await;
    let mut bob = Member::enroll(pki, 122, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), connector());
    let mut b = BrokerClient::start(bob.endpoint.clone(), connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = if let Some(clock) = label_clock {
        let space = alice
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        common::join(pki, &alice, &a, &bob, space).await;
        b.close().await;
        let info = alice.endpoint.space_info(space).await.unwrap();
        let (id, _) = alice
            .endpoint
            .change_space_policy(
                space,
                info.policy_generation,
                rtk_sdk::space_management::PolicyChange {
                    labels: Some(rtk_labels::labels::SpaceLabelPolicy {
                        admission: rtk_labels::labels::AdmissionPolicy::Open,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let seq = a.wait_accepted(id, WAIT).await.unwrap();
        clock.advance(rtk_types::DurationMs::from_secs(1));
        b = BrokerClient::start(bob.endpoint.clone(), connector());
        b.connected(WAIT).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        let local = bob.endpoint.space_inventories(space).await.unwrap().history;
        let peer = alice
            .endpoint
            .space_inventories(space)
            .await
            .unwrap()
            .history;
        assert_ne!(
            local.ranges().last().unwrap().at,
            peer.ranges().last().unwrap().at
        );
        space
    } else {
        direct_space(pki, &alice, &a, &bob).await
    };
    if replay_host_assertion {
        let declaration = alice
            .endpoint
            .publish_gateway_inventory(
                space,
                vec![],
                std::collections::BTreeSet::from(["snapshot host".parse().unwrap()]),
            )
            .await
            .unwrap();
        let seq = a.wait_accepted(declaration, WAIT).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
    }
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    if replay_host_assertion {
        // A new host party is a growth of declared destinations, so Bob's first message only shows
        // him that (§4.3, the pre-send rule).
        let shown = bob
            .endpoint
            .send_text(space, thread, "before the host was shown".into())
            .await;
        assert!(matches!(shown, Err(SdkError::AudienceChanged(at, _)) if at == space));
    }
    let snapshot = bob.snapshot();

    // Bob keeps working after the snapshot: his state generation and his key store's
    // monotonic counter move on.
    let id = bob
        .endpoint
        .send_text(space, thread, "after the snapshot".into())
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    b.close().await;

    // Alice retracts her assertion while Bob cannot observe the sequenced change.
    // Only the admission snapshot will tell him about this replacement.
    let omitted_at = if replay_host_assertion {
        let clear = alice
            .endpoint
            .publish_gateway_inventory(space, vec![], Default::default())
            .await
            .unwrap();
        let seq = a.wait_accepted(clear, WAIT).await.unwrap();
        let inventories = alice.endpoint.gateway_inventories(space).await.unwrap();
        let current = inventories
            .iter()
            .find(|i| i.declaration.statement.device == alice.device)
            .unwrap();
        assert!(current.host_parties.is_empty());
        Some(seq)
    } else {
        None
    };

    // The disk comes back from the snapshot.
    bob.restore(pki, &snapshot).await;
    assert_eq!(bob.endpoint.startup_state(), StartupState::Restored);
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.state, SpaceState::Rejoining);
    assert!(info.devices.is_empty(), "no restored MLS state is used");
    assert!(bob.endpoint.resync_pending().await.unwrap());
    #[cfg(feature = "secret-driver")]
    tells_its_custodian(&bob.endpoint, &alice.endpoint).await;
    // Nothing is sealed under the discarded ratchet.
    assert!(
        bob.endpoint
            .send_text(space, thread, "x".into())
            .await
            .is_ok()
    );

    let b = BrokerClient::start(bob.endpoint.clone(), connector());
    b.connected(WAIT).await.unwrap();
    let request = bob
        .endpoint
        .rejoin_request(space, alice.principal)
        .await
        .unwrap();
    let pending = alice.endpoint.readmit(request).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    if deny_contact {
        bob.narrow_consent(
            pki,
            vec![
                rtk_proto::ConsentRule::new(
                    rtk_proto::ConsentSubject::Anyone,
                    rtk_proto::ConsentAction::Contact,
                    rtk_proto::ConsentDecision::Deny,
                    None,
                    rtk_proto::ConsentScope::Global,
                    None,
                    false,
                    None,
                    None,
                )
                .unwrap(),
            ],
            &[
                rtk_proto::ConsentAction::Contact,
                rtk_proto::ConsentAction::Admission,
                rtk_proto::ConsentAction::Dispatch,
                rtk_proto::ConsentAction::Wake,
            ],
        )
        .await;
        assert!(
            bob.endpoint.accept_welcome(welcome).await.is_err(),
            "rejoin never overrides a current contact denial"
        );
        a.close().await;
        b.close().await;
        return;
    }
    // A sequenced Add alone does not show whose leaf was replaced. A
    // refusal must leave the fresh package usable with the full evidence.
    let mut unmarked = welcome.clone();
    unmarked.commit.statement.readmitted = None;
    unmarked.commit = rtk_proto::Signed::sign(unmarked.commit.statement, &pki.broker).unwrap();
    let refused = bob.endpoint.accept_welcome(unmarked).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::HeaderMismatch);
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Rejoining
    );
    bob.endpoint.accept_welcome(welcome).await.unwrap();
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.state, SpaceState::Active);
    assert_eq!(
        info.epoch,
        alice.endpoint.space_info(space).await.unwrap().epoch
    );
    assert!(info.devices.contains(&bob.device));

    // Messages flow again under the fresh leaf.
    let id = alice
        .endpoint
        .send_text(space, thread, "welcome back".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    let dispatched = bob.endpoint.dispatch(message).await.unwrap();
    match dispatched.message_value.payload() {
        DispatchPayload::Content(Payload::Text(text)) => assert_eq!(text.text, "welcome back"),
        other => panic!("unexpected payload {other:?}"),
    }

    // E2/E3 work stays blocked until the feeds are resynchronized after the restore.
    assert!(matches!(
        bob.endpoint.complete_resync().await,
        Err(SdkError::Outcome(Outcome::PolicyInputStale))
    ));
    broker.read_feeds(&b, &[space]).await;
    bob.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    assert!(bob.endpoint.complete_resync().await.is_err());
    broker.replay_evidence(&bob.endpoint, space).await;
    bob.endpoint.complete_resync().await.unwrap();
    assert!(!bob.endpoint.resync_pending().await.unwrap());
    if let Some(seq) = omitted_at {
        let joined = bob.endpoint.space_inventories(space).await.unwrap();
        assert!(
            joined
                .declarations
                .iter()
                .any(|(at, d)| *at == seq && d.statement.device == alice.device)
        );
        let mut destination = rtk_labels::inventory::Destination {
            id: rtk_labels::inventory::DestinationId([0; 16]),
            name: "known host service".into(),
            kind: rtk_labels::inventory::DestinationKind::Gateway,
            placement: rtk_labels::inventory::Placement::Service {
                operator: Some("snapshot host".parse().unwrap()),
                infrastructure: None,
            },
        };
        destination.id = destination.expected_id().unwrap();
        assert_eq!(
            bob.endpoint
                .publish_gateway_inventory(space, vec![destination.clone()], Default::default())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        // A fresh sequenced declaration from the member can correct its own assertion.
        let clear = alice
            .endpoint
            .publish_gateway_inventory(space, vec![], Default::default())
            .await
            .unwrap();
        let seq = a.wait_accepted(clear, WAIT).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        let allowed = bob
            .endpoint
            .publish_gateway_inventory(space, vec![destination], Default::default())
            .await
            .unwrap();
        b.wait_accepted(allowed, WAIT).await.unwrap();
    }
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endpoint_restored_from_a_snapshot_rejoins_with_a_fresh_leaf() {
    let pki = common::system_pki();
    for deny in [false, true] {
        let broker = pki.sqlite_broker();
        restored_rejoin_case(&pki, &broker, deny, None, false).await;
    }
}

/// PRD §4.6 and §3.5: peers retain different observation times for a shared policy change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn safe_rejoin_preserves_observed_label_changes() {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    restored_rejoin_case(&pki, &broker, false, Some(&clock), false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_direct_space_rejoins_with_current_consent_on_postgresql() {
    let pki = common::system_pki();
    for deny in [false, true] {
        let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
            return;
        };
        restored_rejoin_case(&pki, &broker, deny, None, false).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whole_machine_restore_is_caught_by_the_endpoints_own_messages() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 131, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 132, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    // The database and the key store are snapshotted together.
    let (snapshot, keystore) = bob.snapshot_with_keystore();
    let id = bob
        .endpoint
        .send_text(space, thread, "sent after the snapshot".into())
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    b.close().await;

    // Both come back: authenticated broker evidence catches the rollback before MLS is used.
    bob.restore_with_keystore(&pki, &snapshot, keystore).await;
    assert_eq!(bob.endpoint.startup_state(), StartupState::Restored);
    // The broker shows Bob his own message, which his state does not know: a restore.
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.startup_state() == StartupState::Restored
    })
    .await;
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Rejoining
    );
    assert!(bob.endpoint.resync_pending().await.unwrap());
    a.close().await;
    b.close().await;
}

/// `bob`, whose disk came back from `snapshot`, takes a fresh leaf from `alice` and completes his
/// resynchronization.
async fn put_back(
    pki: &common::Pki,
    broker: &common::SqliteBroker,
    (alice, a): (&Member, &BrokerClient),
    (bob, snapshot): (&mut Member, &[u8]),
    space: rtk_types::SpaceId,
) -> BrokerClient {
    bob.restore(pki, snapshot).await;
    assert_eq!(bob.endpoint.startup_state(), StartupState::Restored);
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let request = bob
        .endpoint
        .rejoin_request(space, alice.principal)
        .await
        .unwrap();
    let pending = alice.endpoint.readmit(request).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    bob.endpoint.accept_welcome(welcome).await.unwrap();
    broker.read_feeds(&b, &[space]).await;
    bob.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    broker.replay_evidence(&bob.endpoint, space).await;
    bob.endpoint.complete_resync().await.unwrap();
    b.flush();
    b
}

/// Wait until `reader` holds `text` in `space`.
async fn reads(reader: &Member, space: rtk_types::SpaceId, text: &str) {
    eventually(&reader.endpoint, || async {
        let found = reader.endpoint.search(space, text.into(), 1).await;
        !found.unwrap().is_empty()
    })
    .await;
}

/// §4.6 and §8.6: a backup may hold a message that was signed and that the broker never got. Put
/// back, the device signs it anew from where the space last saw its chain, and the others miss
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_with_an_unsent_message_ends_no_space() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 141, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 142, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let say = async |bob: &Member, text: &str| {
        let sent = bob.endpoint.send_text(space, thread, text.into()).await;
        sent.unwrap()
    };
    let id = say(&bob, "sequenced").await;
    b.wait_accepted(id, WAIT).await.unwrap();
    b.close().await;

    say(&bob, "unsent").await;
    let signed = bob.endpoint.outbox_batch(16).await.unwrap();
    assert_eq!(signed.len(), 1, "signed, and never given to the broker");
    let snapshot = bob.snapshot();
    say(&bob, "lost with the disk").await;
    // Only what he seals after the backup tells his key store that the backup is older.
    assert_eq!(common::exported_messages(&bob, space).await.len(), 2);

    let b = put_back(&pki, &broker, (&alice, &a), (&mut bob, &snapshot), space).await;
    reads(&alice, space, "unsent").await;
    let id = say(&bob, "afterwards").await;
    b.wait_accepted(id, WAIT).await.unwrap();
    reads(&alice, space, "afterwards").await;
    for member in [&alice, &bob] {
        let info = member.endpoint.space_info(space).await.unwrap();
        assert_eq!(info.state, SpaceState::Active);
    }
    a.close().await;
    b.close().await;
}

/// §4.3 and §4.6: what a person wrote before somebody joined waits for their word on the larger
/// audience, also when their device lost its state in between and was admitted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_readmission_agrees_to_no_larger_audience() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 151, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 152, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 153, PrincipalKind::Human).await;
    for (one, other) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(one, other).await;
    }
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let template = pki.template(rtk_policy::SpaceTemplate::Team);
    let space = alice.endpoint.create_space(template, SpaceKind::Group);
    let space = space.await.unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    b.close().await;

    let draft = "for the two of us";
    let draft_id = bob.endpoint.send_text(space, thread, draft.into()).await;
    let draft_id = draft_id.unwrap();
    let snapshot = bob.snapshot();
    // He still seals it before his disk is lost, which tells his key store that the backup is older.
    let sealed = bob.endpoint.outbox_batch(16).await.unwrap();
    assert!(sealed.iter().any(|(id, _)| *id == draft_id));
    common::join(&pki, &alice, &a, &carol, space).await;

    let b = put_back(&pki, &broker, (&alice, &a), (&mut bob, &snapshot), space).await;
    let changes = bob.endpoint.membership_changes(space).await.unwrap();
    let added: Vec<_> = changes.added.iter().map(|added| added.device).collect();
    assert_eq!(added, [carol.device]);
    assert!(changes.proposal.is_some());
    // Bob's session is at work, and the draft stays.
    let id = alice
        .endpoint
        .send_text(space, thread, "welcome back".into());
    a.wait_accepted(id.await.unwrap(), WAIT).await.unwrap();
    reads(&bob, space, "welcome back").await;
    let status = bob.endpoint.outbox_status(draft_id).await.unwrap();
    assert!(!matches!(status, rtk_sdk::OutboxStatus::Accepted { .. }));

    common::confirm_growth(&bob, space).await;
    b.flush();
    for reader in [&alice, &carol] {
        reads(reader, space, draft).await;
    }
    for client in [a, b, c] {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_recorded_after_a_snapshot_is_never_usable_again_after_its_restore() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 141, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 142, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "view once".into(),
            supersedes: None,
        }),
    );
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    });
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    b.close().await;
    let snapshot = bob.snapshot();
    bob.endpoint.dispatch(message).await.unwrap();
    bob.endpoint.acknowledge(message).await.unwrap();

    // The disk comes back from before the view: the view moved the monotonic generation.
    bob.restore(&pki, &snapshot).await;
    assert_eq!(bob.endpoint.startup_state(), StartupState::Restored);
    let entry = bob.endpoint.inbox_entry(message).await.unwrap().unwrap();
    assert_eq!(entry.state, InboxState::ViewConsumedUnconfirmed);
    assert_eq!(
        bob.endpoint.dispatch(message).await.unwrap_err().outcome(),
        Outcome::ViewConsumedUnconfirmed
    );
    a.close().await;
}

/// PRD §3.5/§7.5: inviter snapshots cannot clear locally observed host assertions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejoin_snapshot_cannot_retract_observed_host_parties() {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    restored_rejoin_case(&pki, &broker, false, Some(&clock), true).await;
}

/// What was read before a space came back does not end the hold on effects, though the server dated it
/// later than the device's own clock says it came back (PRD §4.6 step 5, §3.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn news_from_before_a_readmission_ends_no_hold_though_the_servers_clock_is_ahead() {
    for (seed, feeds_last) in [(191, false), (193, true)] {
        read_before_the_second_return(seed, feeds_last).await;
    }
}

/// Two spaces come back one after the other. Before the second one does, the device reads the feeds
/// and the first one's journal, the feeds first or last.
async fn read_before_the_second_return(seed: u64, feeds_last: bool) {
    let mut pki = common::system_pki();
    let ahead = std::sync::Arc::new(common::OffClock::new(50_000));
    let right = std::mem::replace(&mut pki.clock, ahead);
    let broker = pki.sqlite_broker();
    let served = |pki: &common::Pki, position| {
        let at = pki.now().saturating_add(DurationMs::from_secs(50));
        common::Pki::feeds_at(&pki.broker, at, position)
    };
    pki.clock = right;
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..2 {
        let template = pki.template(rtk_policy::SpaceTemplate::Team);
        let created = alice.endpoint.create_space(template, SpaceKind::Group);
        let space = created.await.unwrap();
        common::join(&pki, &alice, &a, &bob, space).await;
        spaces.push(space);
    }
    let snapshot = bob.snapshot();
    let thread = bob
        .endpoint
        .space_info(spaces[0])
        .await
        .unwrap()
        .main_thread;
    let sent = bob.endpoint.send_text(spaces[0], thread, "later".into());
    b.wait_accepted(sent.await.unwrap(), WAIT).await.unwrap();
    b.close().await;

    bob.restore(&pki, &snapshot).await;
    assert_eq!(bob.endpoint.startup_state(), StartupState::Restored);
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    for space in &spaces {
        let request = bob.endpoint.rejoin_request(*space, alice.principal).await;
        let pending = alice.endpoint.readmit(request.unwrap()).await.unwrap();
        a.wait_accepted(pending.commit, WAIT).await.unwrap();
        let welcome = alice.endpoint.welcome(pending).await.unwrap();
        if *space == spaces[1] {
            if feeds_last {
                broker.replay_evidence(&bob.endpoint, spaces[0]).await;
            }
            broker.read_feeds(&b, &spaces).await;
            if !feeds_last {
                broker.replay_evidence(&bob.endpoint, spaces[0]).await;
            }
        }
        bob.endpoint.accept_welcome(welcome).await.unwrap();
    }
    // An answer about one of the two feeds is none about the other.
    broker.halve_feeds(true);
    broker.read_feeds(&b, &spaces).await;
    broker.halve_feeds(false);
    broker.replay_evidence(&bob.endpoint, spaces[1]).await;
    let early = bob.endpoint.complete_resync().await.unwrap_err();
    assert_eq!(early.outcome(), Outcome::PolicyInputStale, "old feeds");
    // Heads that somebody hands over do not say which spaces they cover (the daemon's local API).
    // With no head of the transparency log, the device still has to ask for itself.
    let mut pushed = served(&pki, 3).statement;
    (pushed.kt_head, pushed.kt_at) = (None, None);
    let pushed = rtk_proto::Signed::sign(pushed, &pki.broker).unwrap();
    bob.endpoint.apply_feeds(pushed).await.unwrap();
    let early = bob.endpoint.complete_resync().await.unwrap_err();
    assert_eq!(early.outcome(), Outcome::PolicyInputStale, "of any spaces");
    // The next session asks before it takes any message.
    b.close().await;
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let gap = Some(rtk_types::UnknownReason::EvidenceGap);
    let gap = Outcome::OutcomeUnknown { reason: gap };
    eventually(&bob.endpoint, || async {
        let early = bob.endpoint.complete_resync().await;
        let early = early.expect_err("an old journal").outcome();
        assert!([Outcome::PolicyInputStale, gap.clone()].contains(&early));
        early == gap
    })
    .await;
    broker.replay_evidence(&bob.endpoint, spaces[0]).await;
    bob.endpoint.complete_resync().await.unwrap();
    a.close().await;
    b.close().await;
}

/// The hold after a restore ends when the news is read, whatever the clock said when the device noticed
/// the restore (PRD §4.6 step 5, §3.9): two days ahead, and set right since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hold_ends_once_a_clock_that_was_days_ahead_is_set_right() {
    let mut pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 197, PrincipalKind::Human).await;
    let his = std::sync::Arc::new(common::OffClock::default());
    pki.clock = his.clone();
    let mut bob = Member::enroll(&pki, 198, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let template = pki.template(rtk_policy::SpaceTemplate::Team);
    let created = alice.endpoint.create_space(template, SpaceKind::Group);
    let space = created.await.unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let snapshot = bob.snapshot();
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    let sent = bob.endpoint.send_text(space, thread, "later".into());
    b.wait_accepted(sent.await.unwrap(), WAIT).await.unwrap();
    b.close().await;

    his.set(DurationMs::from_days(2).as_millis() as i64);
    bob.restore(&pki, &snapshot).await;
    assert_eq!(bob.endpoint.startup_state(), StartupState::Restored);
    his.set(0);
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let request = bob.endpoint.rejoin_request(space, alice.principal).await;
    let pending = alice.endpoint.readmit(request.unwrap()).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    bob.endpoint.accept_welcome(welcome).await.unwrap();
    let early = bob.endpoint.complete_resync().await.unwrap_err();
    assert_eq!(early.outcome(), Outcome::PolicyInputStale, "nothing read");
    broker.read_feeds(&b, &[space]).await;
    broker.replay_evidence(&bob.endpoint, space).await;
    bob.endpoint.complete_resync().await.unwrap();
    a.close().await;
    b.close().await;
}

/// A snapshot includes the encrypted key file. The independent NV reading alone
/// is sufficient to discard stale MLS state before any network contact (§4.6).
#[tokio::test]
async fn independent_counter_survives_a_whole_directory_restore() {
    use rtk_crypto::{FileKeyStore, KeyStore, MachineId, MachineKey, StateCounter, Unlock};
    use std::{
        io,
        sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        },
    };
    struct Counter(Arc<AtomicU64>);
    impl StateCounter for Counter {
        fn read(&self) -> io::Result<u64> {
            Ok(self.0.load(Ordering::SeqCst))
        }
        fn advance(&self, next: u64) -> io::Result<()> {
            assert_eq!(self.0.fetch_add(1, Ordering::SeqCst) + 1, next);
            Ok(())
        }
    }
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 3974, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let snapshot = common::process::snapshot(&member, pki.now());
    let dir = snapshot.path();
    let path = dir.join("keys");
    let before = std::fs::read(&path).unwrap();
    let key = MachineKey::load_or_create(&dir.join("machine-key")).unwrap();
    let machine = MachineId::detect().unwrap();
    let nv = Arc::new(AtomicU64::new(member.keystore.state_counter()));
    let open = || {
        FileKeyStore::open(&path, Unlock::MachineKey(&key), &machine)
            .unwrap()
            .with_counter(Counter(nv.clone()))
            .unwrap()
    };
    let keys = open();
    let next = keys.advance_state_counter().unwrap();
    drop(keys);
    assert_eq!(nv.load(Ordering::SeqCst), next);
    std::fs::write(&path, before).unwrap();
    let mut config = pki.config(Arc::new(rtk_crypto::MemoryKeyStore::new()), 3974);
    config.keystore = Arc::new(open());
    let endpoint = rtk_sdk::Endpoint::open(
        rtk_store::EndpointStore::open(dir.join("endpoint.db")).unwrap(),
        config,
    )
    .await
    .unwrap();
    assert_eq!(endpoint.startup_state(), StartupState::Restored);
    assert!(endpoint.space_info(space).await.unwrap().devices.is_empty());
}

/// §4.6 step 4. The inviter goes offline before restore and reads the next message on return.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_opted_in_space_replaces_the_known_leaf_without_an_online_inviter() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 841, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 842, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let options = rtk_sdk::space_management::CreationOptions {
        name: "return".into(),
        policy: None,
        confidentiality: rtk_types::Confidentiality::Sealed,
        discoverability: rtk_types::Discoverability::Private,
        default_burn: None,
        retention: None,
        group: rtk_mls::GroupPolicy {
            external_rejoin: true,
            ..Default::default()
        },
        witness_k: None,
        kt_max_staleness: None,
        verified_within: None,
    };
    let space = alice
        .endpoint
        .create_named_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
            options,
        )
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    broker.answer(
        rtk_broker::endpoint_state::REJOIN_POINT,
        Box::new(move |_, _, _| {
            Ok(
                rtk_codec::to_vec(&(epoch, None::<rtk_proto::Signed<rtk_proto::RejoinPoint>>))
                    .unwrap(),
            )
        }),
    );
    a.close().await;
    b.close().await;
    let snapshot = bob.snapshot();
    bob.endpoint
        .send_text(space, thread, "outside the snapshot".into())
        .await
        .unwrap();
    assert!(!common::exported_messages(&bob, space).await.is_empty());
    bob.restore(&pki, &snapshot).await;
    assert_eq!(bob.endpoint.startup_state(), StartupState::Restored);
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    bob.endpoint.drive_rejoin(&b).await.unwrap();
    b.flush();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().state == SpaceState::Active
    })
    .await;
    broker.read_feeds(&b, &[space]).await;
    bob.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    broker.replay_evidence(&bob.endpoint, space).await;
    bob.endpoint.complete_resync().await.unwrap();
    let id = bob
        .endpoint
        .send_text(space, thread, "after external return".into())
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    reads(&alice, space, "after external return").await;
    a.close().await;
    b.close().await;
}

/// §4.6. A server that refuses the public rejoin point of one space gets those of the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_rejoin_point_holds_up_no_other_space() {
    use rtk_broker::endpoint_state::{REJOIN_POINT, RejoinQuery};
    use std::{
        collections::BTreeSet,
        sync::{Arc, Mutex},
    };
    let clock = common::OffClock::default();
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 843, PrincipalKind::Human).await;
    let mut spaces = BTreeSet::new();
    for name in ["one", "two", "three"] {
        let options = rtk_sdk::space_management::CreationOptions {
            name: name.into(),
            policy: None,
            confidentiality: rtk_types::Confidentiality::Sealed,
            discoverability: rtk_types::Discoverability::Private,
            default_burn: None,
            retention: None,
            group: rtk_mls::GroupPolicy {
                external_rejoin: true,
                ..Default::default()
            },
            witness_k: None,
            kt_max_staleness: None,
            verified_within: None,
        };
        let template = pki.template(rtk_policy::SpaceTemplate::Team);
        let space = alice
            .endpoint
            .create_named_space(template, SpaceKind::Group, options)
            .await
            .unwrap();
        spaces.insert(space);
    }
    let taken = Arc::new(Mutex::new((None, BTreeSet::new())));
    let seen = taken.clone();
    broker.answer(
        REJOIN_POINT,
        Box::new(move |_, _, frame| {
            let asked: rtk_proto::Signed<RejoinQuery> = rtk_codec::from_slice(&frame.body).unwrap();
            let space = asked.statement.space;
            let (refused, taken) = &mut *seen.lock().unwrap();
            if *refused.get_or_insert(space) == space {
                return Err(Outcome::PolicyDenied);
            }
            taken.insert(space);
            Ok(rtk_codec::to_vec(&()).unwrap())
        }),
    );
    let client = BrokerClient::start_bootstrap(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.flush();
    // Every new epoch has a point of its own.
    for space in &spaces {
        let held = alice.endpoint.space_info(*space).await.unwrap();
        let change = rtk_sdk::space_management::PolicyChange {
            retention: rtk_types::RetentionClass::new(
                DurationMs::from_millis(0),
                Some(DurationMs::from_days(3)),
            ),
            ..Default::default()
        };
        let (id, _) = alice
            .endpoint
            .change_space_policy(*space, held.policy_generation, change)
            .await
            .unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
    }
    eventually(&alice.endpoint, || async {
        clock.advance(DurationMs::from_secs(5));
        client.flush();
        taken.lock().unwrap().1.len() == spaces.len() - 1
    })
    .await;
    let (refused, taken) = taken.lock().unwrap().clone();
    spaces.remove(&refused.unwrap());
    assert_eq!(taken, spaces);
    client.close().await;
}
