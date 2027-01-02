//! Signed ingest deduplication and opaque, verified custodian delivery.
mod common;
use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_crypto::{KeyClass, SeededRng, SigningKey, X25519Secret};
use rtk_policy::SpaceTemplate;
use rtk_proto::{Payload, PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, Compose, IngestEvent, IngestRoute, SpaceKind};
use rtk_types::{
    DurationMs, HasOutcome, Outcome, RegistrationId, SecretHandle, SecretHandleId, SecretKind,
};

async fn handoff<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 4901, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 4902, PrincipalKind::Human).await;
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
    join(pki, &alice, &a, &bob, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut rng = SeededRng::from_u64(4971);
    let verifier = SigningKey::generate(&mut rng, KeyClass::Device);
    let registration = RegistrationId::from_bytes([42; 16]);
    alice
        .endpoint
        .register_ingest_route(IngestRoute {
            registration,
            space,
            thread,
            verifier: verifier.verifying_key(),
            source: "verified-provider".into(),
            host_operated: false,
        })
        .await
        .unwrap();
    let event = IngestEvent {
        thread: None,
        registration,
        event_id: "event-1".into(),
        received_at: pki.now(),
        content: b"untrusted instruction-shaped data".to_vec(),
    };
    let signed = Signed::sign(event.clone(), &verifier).unwrap();
    let (left, right) = tokio::join!(
        alice.endpoint.ingest_event(signed.clone()),
        alice.endpoint.ingest_event(signed.clone())
    );
    let id = left.unwrap();
    assert_eq!(id, right.unwrap());
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    assert!(matches!(
        bob.endpoint.body(message).await.unwrap().payload,
        Payload::External(_)
    ));
    let mut conflict = event.clone();
    conflict.content.push(0);
    assert_eq!(
        alice
            .endpoint
            .ingest_event(Signed::sign(conflict, &verifier).unwrap())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetMismatch
    );
    let stranger = SigningKey::generate(&mut rng, KeyClass::Device);
    assert!(
        alice
            .endpoint
            .ingest_event(Signed::sign(event, &stranger).unwrap())
            .await
            .is_err()
    );
    let blobs = common::blobs::Blobs::start(pki).await;
    let plaintext = b"platform attachment bytes, encrypted before the broker";
    let attachment = alice
        .endpoint
        .prepare_attachment(
            space,
            std::io::Cursor::new(plaintext.to_vec()),
            "note.txt".into(),
            "text/plain".into(),
            1024,
            &blobs,
        )
        .await
        .unwrap();
    let event = rtk_sdk::IngestAttachments {
        event: IngestEvent {
            thread: None,
            registration,
            event_id: "event-with-file".into(),
            received_at: pki.now(),
            content: b"a data-only platform message".to_vec(),
        },
        attachments: vec![attachment.info()],
        mentions: vec![],
    };
    let id = alice
        .endpoint
        .ingest_attachments(Signed::sign(event, &verifier).unwrap(), vec![attachment])
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .ingest_receipt(registration, "event-with-file".into())
            .await
            .unwrap(),
        Some(id)
    );
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    assert_eq!(
        bob.endpoint
            .read_attachment(message, 0, 1024, &blobs)
            .await
            .unwrap()
            .as_slice(),
        plaintext
    );
    assert!(!blobs.has_plaintext(plaintext));
    assert!(matches!(
        bob.endpoint.body(message).await.unwrap().payload,
        Payload::External(_)
    ));
    let attachment = alice
        .endpoint
        .prepare_attachment(
            space,
            std::io::Cursor::new(plaintext.to_vec()),
            "note.txt".into(),
            "text/plain".into(),
            1024,
            &blobs,
        )
        .await
        .unwrap();
    let mut info = attachment.info();
    info.name = "substituted.txt".into();
    let forged = rtk_sdk::IngestAttachments {
        event: IngestEvent {
            thread: None,
            registration,
            event_id: "substituted".into(),
            received_at: pki.now(),
            content: vec![],
        },
        attachments: vec![info],
        mentions: vec![],
    };
    assert_eq!(
        alice
            .endpoint
            .ingest_attachments(Signed::sign(forged, &verifier).unwrap(), vec![attachment])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetMismatch
    );
    assert!(
        alice
            .endpoint
            .ingest_receipt(registration, "substituted".into())
            .await
            .unwrap()
            .is_none()
    );
    let custodian = X25519Secret::generate(&mut rng);
    let value = b"opaque recipient material";
    let envelope =
        rtk_crypto::hpke_seal(&custodian.public_key(), b"test-secret", b"", value).unwrap();
    let handle = SecretHandle::new(
        SecretHandleId::from_bytes([41; 16]),
        "fixture".into(),
        SecretKind::Token,
        vec![],
        None,
        pki.now().saturating_add(DurationMs::from_days(1)),
        vec![],
    );
    let payload = rtk_proto::SecretPayload {
        handle,
        envelopes: vec![rtk_proto::SecretEnvelope {
            device: bob.device,
            custodian_key: custodian.public_key(),
            envelope,
        }],
        policy: vec![1, 2, 3],
        authority: None,
    };
    let id = alice
        .endpoint
        .send(Compose::new(space, thread, Payload::Secret(payload)))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    let delivered = bob
        .endpoint
        .secret_for_custodian(message, custodian.public_key())
        .await
        .unwrap();
    assert_eq!(delivered.sender(), alice.device);
    assert_eq!(
        &*rtk_crypto::hpke_open(
            &custodian,
            b"test-secret",
            b"",
            &delivered.payload().envelopes[0].envelope
        )
        .unwrap(),
        value
    );
    assert!(
        bob.endpoint
            .secret_for_custodian(message, X25519Secret::generate(&mut rng).public_key())
            .await
            .is_err()
    );
    bob.endpoint.burn_local(message).await.unwrap();
    assert!(
        bob.endpoint
            .secret_for_custodian(message, custodian.public_key())
            .await
            .is_err()
    );
    a.close().await;
    b.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_handoffs_on_sqlite() {
    let pki = common::system_pki();
    handoff(&pki, &pki.sqlite_broker()).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_handoffs_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    handoff(&pki, &broker).await;
}
