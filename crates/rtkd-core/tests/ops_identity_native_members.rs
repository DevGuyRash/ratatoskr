//! Real broker membership and fork publication (PRD §4.3, §4.7, §6.6, §12.4).
#![cfg(any(unix, windows))]
#[path = "ops_identity_tokens.rs"]
#[allow(dead_code, unused_imports)]
mod fixture;
use rtk_api::{dto::*, ops};
use std::{path::Path, sync::Arc};
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let child = args.get(1).is_some_and(|arg| arg == "broker");
    #[cfg(target_os = "linux")]
    if child && let Some(index) = args.iter().position(|arg| arg == "--parent-pid") {
        rtkd_core::process::prepare_managed_child(args[index + 1].parse().unwrap()).unwrap();
    }
    // This harness-free executable also hosts the broker. The MSVC debug
    // futures exceed the executable's default main-thread stack.
    std::thread::Builder::new()
        .name("native-members".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            if child {
                runtime.block_on(broker(&args));
            } else {
                runtime.block_on(embedded_shutdown());
                runtime.block_on(members());
                runtime.block_on(sibling_revocation());
            }
        })
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

async fn embedded_shutdown() {
    use rtkd_core::endpoint::EndpointRuntime;

    let state = tempfile::tempdir().unwrap();
    let runtime = EndpointRuntime::open(state.path()).await.unwrap();
    let key = runtime.endpoint().device_key();
    runtime.start_embedded_broker().await.unwrap();
    let status = runtime.sequencer().await.unwrap().status();
    runtime.shutdown().await;
    // Observe the driver's end before dropping the runtime could abort it.
    assert!(status.has_changed().is_err(), "embedded driver still alive");
    drop(runtime);
    let reopened = EndpointRuntime::open(state.path()).await.unwrap();
    assert_eq!(reopened.endpoint().device_key(), key);
}

async fn sibling_revocation() {
    use rtk_types::HasOutcome;
    let (alice, sibling, receipts) = fixture::member_pair_with_sibling(true).await;
    let a = alice.runtime.endpoint();
    let b = sibling.runtime.endpoint();
    assert_eq!(alice.runtime.principal(), sibling.runtime.principal());
    assert_ne!(a.device(), b.device());
    let mut create = fixture::support_create();
    create.history_policy = HistoryPolicy::None;
    let space = completed(alice.call::<ops::SpaceCreate>(&create).await).space;
    receipts.start_broker(&alice.runtime).await;
    let client = alice.runtime.sequencer().await.unwrap();
    // The fixture certified the sibling locally. Publish that device-set change through
    // the principal's journal and identity authority before its space admission: the home
    // broker validates the joining device against its current KT entry.
    a.submit_identity_record(
        &client,
        rtk_identity::IdentityRecord::DeviceSet(rtk_identity::DeviceSetChange::Admitted {
            proof: a
                .identity_facts(alice.runtime.principal())
                .await
                .unwrap()
                .chain[1]
                .proof
                .clone(),
            certificate: b.identity().await.unwrap().certificate,
            signer: a.device_key(),
        }),
    )
    .await
    .unwrap();
    rtkd_core::identity::maintain(&alice.runtime).await.unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) = b
        .consider_invitation(a.invite(space, sibling.runtime.principal()).await.unwrap())
        .await
        .unwrap()
    else {
        panic!("sibling consents to its own principal's space")
    };
    let pending = a.admit(*offer).await.unwrap();
    a.bind_native_admission(pending).await.unwrap();
    // A requested remote attachment is refused while the embedded broker runs, and preserves its
    // session. Only changing an already remote session's provisioned URL replaces its client.
    let directory = alice.directory.path().join("broker");
    let provision = rtkd_core::endpoint::RemoteBrokerProvision {
        endpoint: "wss://127.0.0.1:1/v1/ws".into(),
        ca: std::fs::read(directory.join("tls.der")).unwrap(),
        broker: rtk_sdk::local_broker::key(&directory).unwrap(),
        anchor: alice.runtime.broker_anchor().await.unwrap(),
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
    };
    let path = alice.directory.path().join("remote-broker.rce");
    std::fs::write(&path, rtk_codec::to_vec(&provision).unwrap()).unwrap();
    let refused = alice
        .runtime
        .start_remote_broker(&provision.endpoint)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), rtk_types::Outcome::PolicyDenied);
    assert!(Arc::ptr_eq(
        &client,
        &alice.runtime.sequencer().await.unwrap()
    ));
    std::fs::remove_file(path).unwrap();
    a.commit_native_change(&client, pending.commit)
        .await
        .unwrap();
    b.accept_welcome(a.welcome(pending).await.unwrap())
        .await
        .unwrap();
    let epoch = a.space_info(space).await.unwrap().epoch;
    a.acknowledge_membership(space, None).await.unwrap();
    // Observe an actual session, independently of what the removing endpoint lists.
    let port = std::fs::read_to_string(directory.join("port")).unwrap();
    let connector =
        rtk_sdk::local_broker::connector(&directory, port.trim().parse().unwrap(), b.clock())
            .unwrap();
    let other = rtk_sdk::BrokerClient::start(b.clone(), connector);
    let wait = std::time::Duration::from_secs(20);
    other.connected(wait).await.unwrap();
    let mut status = other.status();
    let revoked = completed(
        alice
            .call::<ops::DeviceRevoke>(&DeviceRequest { device: b.device() })
            .await,
    );
    assert!(revoked.seq.0 > 0);
    tokio::time::timeout(wait, status.wait_for(|state| !state.in_session()))
        .await
        .expect("the broker ends the revoked session")
        .unwrap();
    assert!(client.status().borrow().in_session());
    other.close().await;
    assert_eq!(a.space_info(space).await.unwrap().epoch, epoch + 1);
    assert_eq!(
        a.remove_device(space, b.device())
            .await
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::NotFound,
        "the revoked leaf is no longer in the MLS roster"
    );
    alice.runtime.stop_embedded_broker().await.unwrap();
    alice.close().await;
    sibling.close().await;
}
async fn broker(args: &[String]) {
    let index = args.iter().position(|arg| arg == "--config").unwrap();
    let path = Path::new(&args[index + 1]);
    let directory = path.parent().unwrap();
    let config: toml::Value = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let listen = config["server"]["listen"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
        vec![std::fs::read(directory.join("tls.der")).unwrap().into()],
        zeroize::Zeroizing::new(std::fs::read(directory.join("tls-key.der")).unwrap()),
    )
    .unwrap();
    let broker = rtk_sdk::local_broker::listen(
        directory,
        &identity,
        None,
        Arc::new(rtk_env::SystemClock),
        listen,
    )
    .await
    .unwrap();
    // BrokerSession normally kills and reaps this child. EOF covers an abrupt parent exit.
    #[cfg(not(target_os = "linux"))]
    {
        assert!(args.iter().any(|arg| arg == "--parent-stdin"));
        rtk_broker::parent_closed().await.unwrap();
    }
    #[cfg(target_os = "linux")]
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .unwrap()
        .recv()
        .await;
    broker.shutdown().await;
}
fn completed<T: std::fmt::Debug>(response: Response<T>) -> T {
    match response.reply {
        Reply::Completed { result } => result,
        other => panic!("expected completed: {other:?}"),
    }
}
async fn members() {
    let (alice, bob, receipts) = fixture::member_pair().await;
    let a = alice.runtime.endpoint();
    let b = bob.runtime.endpoint();
    let mut create = fixture::support_create();
    create.template = "template.team".parse().unwrap();
    create.history_policy = HistoryPolicy::None;
    let space = completed(alice.call::<ops::SpaceCreate>(&create).await);
    let rtk_sdk::JoinDecision::Offer(offer) = b
        .consider_invitation(
            a.invite(space.space, bob.runtime.principal())
                .await
                .unwrap(),
        )
        .await
        .unwrap()
    else {
        panic!("fixture admission consent");
    };
    let pending = a.admit(*offer).await.unwrap();
    a.bind_native_admission(pending).await.unwrap();
    receipts.start_broker(&alice.runtime).await;
    let client = alice.runtime.sequencer().await.unwrap();
    a.commit_native_change(&client, pending.commit)
        .await
        .unwrap();
    b.accept_welcome(a.welcome(pending).await.unwrap())
        .await
        .unwrap();
    assert_eq!(a.space_info(space.space).await.unwrap().members.len(), 2);
    // A fork with a live broker must publish the new MLS space before its queued copies send.
    let mut rights = a
        .authority_view(space.space, alice.runtime.principal())
        .await
        .unwrap()
        .rights;
    rights.insert(rtk_policy::Right::new("project").unwrap());
    let authority = a
        .publish_authority(
            space.space,
            alice.runtime.principal(),
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client
        .wait_accepted(authority, std::time::Duration::from_secs(30))
        .await
        .unwrap();
    let consent = a
        .publish_derivative_consent(space.space, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    client
        .wait_accepted(consent, std::time::Duration::from_secs(30))
        .await
        .unwrap();
    let mut compose = rtk_sdk::Compose::new(
        space.space,
        a.space_info(space.space).await.unwrap().main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "fork published through the embedded broker".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.project = rtk_proto::DerivativeValue::Allow;
    let selected = a.send(compose).await.unwrap();
    client
        .wait_accepted(selected, std::time::Duration::from_secs(30))
        .await
        .unwrap();
    let reference = a.sent_ref(selected).await.unwrap();
    create.name = "published fork".into();
    let fork = completed(
        alice
            .call::<ops::SpaceFork>(&ForkRequest {
                create,
                sources: vec![reference],
            })
            .await,
    );
    assert_ne!(fork.space, space.space);
    assert_eq!(
        a.space_info(fork.space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    let copied = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let entries = a.history(fork.space).await.unwrap();
            if let Some(entry) = entries
                .into_iter()
                .find(|entry| entry.kind == rtk_types::Kind::External)
            {
                break entry.message;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the published fork sends its re-encrypted content");
    assert_eq!(
        a.projection_manifest(copied)
            .await
            .unwrap()
            .statement
            .selection
            .sources,
        vec![reference]
    );
    let removed = completed(
        alice
            .call::<ops::SpaceRemove>(&RemoveRequest {
                space: space.space,
                principal: bob.runtime.principal(),
                device: None,
            })
            .await,
    );
    assert!(removed.seq.0 > 0);
    assert!(
        !a.space_info(space.space)
            .await
            .unwrap()
            .members
            .contains(&bob.runtime.principal())
    );
    let left = alice
        .call::<ops::SpaceLeave>(&SpaceLeaveRequest {
            space: space.space,
            leave_unadministered: true,
        })
        .await;
    assert!(matches!(
        left.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::LeavePending,
            ..
        }
    ));
    assert_eq!(
        a.space_info(space.space).await.unwrap().state,
        rtk_sdk::SpaceState::Leaving
    );
    use rtk_types::HasOutcome;
    assert_eq!(
        a.send(rtk_sdk::Compose::new(
            space.space,
            a.space_info(space.space).await.unwrap().main_thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "test.after-leave".into(),
                body: vec![]
            })
        ))
        .await
        .unwrap_err()
        .outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    // A surviving device revokes a certified sibling through the broker.
    let identity = a.identity().await.unwrap();
    let sibling = rtk_types::DeviceId::from_bytes([123; 16]);
    let key = rtk_crypto::SigningKey::generate(&mut rand_core::OsRng, rtk_crypto::KeyClass::Device);
    let certificate = rtk_proto::Signed::sign(
        rtk_proto::DeviceCertificate {
            device: sibling,
            principal: alice.runtime.principal(),
            device_key: key.verifying_key(),
            client_class: identity.certificate.statement.client_class,
            key_custody: identity.certificate.statement.key_custody.clone(),
            issued_at: a.now(),
            admitted_by: rtk_proto::Admitter::Device(a.device()),
        },
        &receipts.first,
    )
    .unwrap();
    let mut facts = a.identity_facts(alice.runtime.principal()).await.unwrap();
    facts.chain.push(rtk_sdk::ChainEntry {
        proof: rtk_identity::DeviceProof::direct(&certificate, &key).unwrap(),
        certificate,
        signer: a.device_key(),
    });
    a.record_principal(facts).await.unwrap();
    let revoked = completed(
        alice
            .call::<ops::DeviceRevoke>(&DeviceRequest { device: sibling })
            .await,
    );
    assert!(revoked.seq.0 > 0);
    assert!(
        !a.identity_devices(alice.runtime.principal())
            .await
            .unwrap()
            .iter()
            .any(|certificate| certificate.statement.device == sibling)
    );
    assert_eq!(
        a.identity_certificate(sibling).await.unwrap_err().outcome(),
        rtk_types::Outcome::NotFound
    );
    assert_eq!(
        completed(
            alice
                .call::<ops::DeviceRevoke>(&DeviceRequest { device: sibling })
                .await
        )
        .seq,
        revoked.seq
    );
    alice.close().await;
    bob.close().await;
}
