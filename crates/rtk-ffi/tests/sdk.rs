//! Rust callers use the same exported C functions and exact SDK outcomes.
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "support/surface.rs"]
mod surface;

use rtk_crypto::{MemoryKeyStore, SeededRng};
use rtk_ffi::*;
use rtk_identity::{EnrollmentMode, EnrollmentProof, EnrollmentTicket, TicketIssuer};
use rtk_proto::{PrincipalCredential, PrincipalKind, Signed};
use rtk_sdk::Identity;
use rtk_store::EndpointStore;
use rtk_types::{ClientClass, DurationMs, HasOutcome, KeyCustody, PrincipalId};
use serde_json::json;
use std::ffi::c_void;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use surface::{call, outcome, success, value};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn c_abi_bootstraps_a_standalone_endpoint_from_a_state_directory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap().as_bytes().to_vec();
    // SAFETY: `path` is initialized, immutable and live for the synchronous call.
    let configuration = success(unsafe { rtk_endpoint_open(path.as_ptr(), path.len()) });
    let client = success(rtk_client_create(configuration));
    success(rtk_free(configuration));
    assert_eq!(rtk_abi_version(), ABI_VERSION);
    let device = value(client, json!({"op":"device"}));
    assert!(device["device"].as_str().is_some());
    assert!(device["public_key"].is_array());
    assert!(value(client, json!({"op":"identity"})).is_object());
    success(rtk_free(client));

    let empty = [];
    // SAFETY: An empty initialized path is live for the synchronous call.
    assert_eq!(
        outcome(&unsafe { rtk_endpoint_open(empty.as_ptr(), 0) }),
        "malformed"
    );
    let nul = [b'x', 0, b'y'];
    // SAFETY: `nul` is initialized, immutable and live for the synchronous call.
    assert_eq!(
        outcome(&unsafe { rtk_endpoint_open(nul.as_ptr(), nul.len()) }),
        "malformed"
    );
}

#[test]
fn fresh_device_enrolls_through_handles_and_reopens_its_real_sqlite_store() {
    let pki = common::system_pki();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("endpoint.db");
    let keys = Arc::new(MemoryKeyStore::new());
    let config = prepare(
        EndpointStore::open(&path).unwrap(),
        pki.config(keys.clone(), 810),
        false,
    )
    .unwrap();
    let client = success(rtk_client_create(config));
    success(rtk_free(config));
    for op in ["device", "identity", "spaces", "inbox", "pair"] {
        assert_eq!(
            outcome(&call(client, json!({"op":op, "unexpected":0}))),
            "malformed"
        );
    }
    assert_eq!(
        outcome(&call(client, json!({"op":"identity"}))),
        "not-admitted"
    );
    let mut rng = SeededRng::from_u64(811);
    let (mut ticket, token) = EnrollmentTicket::issue_default(
        TicketIssuer::Org(pki.org),
        pki.org,
        None,
        EnrollmentMode::AgentTicket,
        pki.now(),
        &mut rng,
    )
    .unwrap();
    let token = Arc::new(token);
    let handle = prepare_enrollment_token(token.clone()).unwrap();
    assert_eq!(outcome(&rtk_buffer_len(handle)), "malformed");
    let proof: EnrollmentProof = serde_json::from_value(value(
        client,
        json!({"op":"enrollment-proof", "ticket":ticket, "token":handle}),
    ))
    .unwrap();
    let claim = ticket.redeem(&token, &proof, pki.now()).unwrap();
    success(rtk_free(handle));
    assert_eq!(
        outcome(&call(
            client,
            json!({"op":"enrollment-proof", "ticket":ticket, "token":handle})
        )),
        "malformed"
    );
    let principal = PrincipalId::from_bytes([81; 16]);
    let certificate = ticket
        .certificate_template(
            &claim,
            principal,
            ClientClass::Native,
            KeyCustody::PrincipalHeld,
            pki.now(),
            Some(claim.device),
        )
        .unwrap();
    let certificate = serde_json::from_value(value(
        client,
        json!({"op":"certify-device", "certificate":certificate}),
    ))
    .unwrap();
    let identity = Identity {
        certificate,
        certificate_signer: proof.device_key,
        credential: Signed::sign(
            PrincipalCredential {
                principal_id: principal,
                kind: PrincipalKind::Human,
                org: pki.org,
                handle: None,
                controller_set: Some(common::controllers(principal)),
                issued_at: pki.now(),
                expiry: pki.now().saturating_add(DurationMs::from_days(1)),
            },
            &pki.authority,
        )
        .unwrap(),
        authority: pki.authority_cert.clone(),
    };
    let mut forged = identity.clone();
    forged.certificate.statement.principal = PrincipalId::from_bytes([82; 16]);
    assert_eq!(
        outcome(&call(client, json!({"op":"enroll", "identity":forged}))),
        "signature-invalid"
    );
    assert!(value(client, json!({"op":"enroll", "identity":identity})).is_null());
    assert_eq!(
        value(client, json!({"op":"identity"})),
        serde_json::to_value(&identity).unwrap()
    );
    assert_eq!(
        outcome(&call(client, json!({"op":"pair"}))),
        "capability-absent"
    );
    success(rtk_free(client));
    let config = prepare(
        EndpointStore::open(&path).unwrap(),
        pki.config(keys, 812),
        true,
    )
    .unwrap();
    let reopened = success(rtk_client_create(config));
    success(rtk_free(config));
    assert_eq!(
        value(reopened, json!({"op":"identity"})),
        serde_json::to_value(identity).unwrap()
    );
    success(rtk_free(reopened));
}

/// # Safety
/// context must point to an AtomicUsize kept alive through the poll.
unsafe extern "C" fn count(context: *mut c_void, _: u64) {
    // SAFETY: Each test supplies an AtomicUsize shared for the synchronous callback lifetime.
    unsafe { &*context.cast::<AtomicUsize>() }.fetch_add(1, Ordering::SeqCst);
}

#[test]
fn pending_poll_is_cancellable_and_client_shutdown_requires_quiescent_streams() {
    let rt = runtime();
    let pki = common::system_pki();
    let member = rt.block_on(common::Member::enroll(&pki, 830, PrincipalKind::Human));
    let config = prepare_existing(member.endpoint.clone()).unwrap();
    let client = success(rtk_client_create(config));
    success(rtk_free(config));
    let stream = success(rtk_stream_create(client));
    let called = Arc::new(AtomicUsize::new(0));
    // SAFETY: callback and context stay valid through the poll; no pointer is retained.
    success(unsafe {
        rtk_stream_poll(
            stream,
            0,
            Some(count),
            Arc::as_ptr(&called).cast_mut().cast(),
        )
    });
    assert_eq!(called.load(Ordering::SeqCst), 1);
    // SAFETY: Same callback/context contract; a zero wait needs no asynchronous lifetime.
    let idle = unsafe {
        rtk_stream_poll(
            stream,
            0,
            Some(count),
            Arc::as_ptr(&called).cast_mut().cast(),
        )
    };
    assert_eq!(success(idle), 0);
    let worker_called = called.clone();
    let worker = std::thread::spawn(move || {
        loop {
            // SAFETY: worker_called owns the context until poll returns on this same thread.
            let result = unsafe {
                rtk_stream_poll(
                    stream,
                    MAX_WAIT_MS,
                    Some(count),
                    Arc::as_ptr(&worker_called).cast_mut().cast(),
                )
            };
            // The admission probe is itself a competing poll; an overload means this call
            // did not start waiting. Retry until the public busy result proves admission.
            if outcome(&result) != "overloaded" {
                return result;
            }
            std::thread::yield_now();
        }
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        // SAFETY: callback/context remain valid; overloaded proves the worker owns the poll.
        let probe = unsafe {
            rtk_stream_poll(
                stream,
                0,
                Some(count),
                Arc::as_ptr(&called).cast_mut().cast(),
            )
        };
        if outcome(&probe) == "overloaded" {
            break;
        }
        if worker.is_finished() {
            let ended = worker.join().unwrap();
            panic!("poll worker ended before admission: {}", outcome(&ended));
        }
        assert!(Instant::now() < deadline, "worker admitted");
        std::thread::yield_now();
    }
    assert_eq!(outcome(&rtk_free(stream)), "overloaded");
    assert_eq!(outcome(&rtk_free(client)), "overloaded");
    success(rtk_stream_cancel(stream));
    assert_eq!(outcome(&worker.join().unwrap()), "target-unavailable");
    assert_eq!(called.load(Ordering::SeqCst), 1);
    success(rtk_free(stream));
    success(rtk_free(client));
}

#[test]
fn sdk_refusals_and_secret_handle_projection_survive_the_boundary() {
    use common::{Member, WAIT, eventually};
    use rtk_crypto::X25519Secret;
    use rtk_policy::SpaceTemplate;
    use rtk_proto::{Payload, SecretEnvelope, SecretPayload};
    use rtk_sdk::{BrokerClient, Compose, SpaceKind};
    use rtk_types::{SecretHandle, SecretHandleId, SecretKind};
    let rt = runtime();
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let (alice, bob, a, b, space, message) = rt.block_on(async {
        let alice = Member::enroll(&pki, 840, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, 841, PrincipalKind::Human).await;
        common::introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        common::join(&pki, &alice, &a, &bob, space).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let custodian = X25519Secret::generate(&mut SeededRng::from_u64(842));
        let handle = SecretHandle::new(
            SecretHandleId::from_bytes([84; 16]),
            "test handle".into(),
            SecretKind::Token,
            vec![],
            None,
            pki.now().saturating_add(DurationMs::from_days(1)),
            vec![],
        );
        let envelope = rtk_crypto::hpke_seal(
            &custodian.public_key(),
            b"ffi-test",
            b"",
            b"custodian-only canary material",
        )
        .unwrap();
        let payload = SecretPayload {
            handle,
            envelopes: vec![SecretEnvelope {
                device: bob.device,
                custodian_key: custodian.public_key(),
                envelope,
            }],
            policy: vec![41, 42, 43],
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
        (alice, bob, a, b, space, message)
    });
    let config = prepare_existing(bob.endpoint.clone()).unwrap();
    let client = success(rtk_client_create(config));
    success(rtk_free(config));
    let body = value(client, json!({"op":"receive", "message":message}));
    let secret = body["payload"]["secret"].as_object().unwrap();
    assert_eq!(secret.keys().collect::<Vec<_>>(), vec!["handle"]);
    let bytes = serde_json::to_string(&body).unwrap();
    for absent in [
        "envelopes",
        "custodian_key",
        "policy",
        "custodian-only canary material",
        "franking_key",
        "effect_key",
    ] {
        assert!(!bytes.contains(absent));
    }
    let invalid = rtk_types::MessageRef {
        space,
        seq: rtk_types::Seq(u64::MAX),
        header_digest: message.header_digest,
    };
    let expected = rt
        .block_on(bob.endpoint.body(invalid))
        .unwrap_err()
        .outcome();
    let refused = call(client, json!({"op":"receive", "message":invalid}));
    assert_eq!(outcome(&refused), expected.to_string());
    assert_eq!(
        refused.code,
        u32::from(rtk_api::outcomes::exit_code(&expected))
    );
    success(rtk_free(client));
    rt.block_on(async {
        a.close().await;
        b.close().await;
    });
    drop(alice);
    drop(bob);
}

#[test]
fn panicking_host_destructors_cannot_unwind_into_c_even_with_a_panicking_payload() {
    use rtk_crypto::rand_core::{CryptoRng, RngCore};
    struct Payload;
    impl Drop for Payload {
        fn drop(&mut self) {
            panic!("test panic payload destructor");
        }
    }
    struct PanicRng;
    impl Drop for PanicRng {
        fn drop(&mut self) {
            std::panic::panic_any(Payload);
        }
    }
    impl CryptoRng for PanicRng {}
    impl RngCore for PanicRng {
        fn next_u32(&mut self) -> u32 {
            0
        }
        fn next_u64(&mut self) -> u64 {
            0
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(0);
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rtk_crypto::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    let pki = common::system_pki();
    let mut config = pki.config(Arc::new(MemoryKeyStore::new()), 851);
    config.rng = Box::new(PanicRng);
    let handle = prepare(EndpointStore::in_memory().unwrap(), config, false).unwrap();
    let result = rtk_free(handle);
    assert_eq!(outcome(&result), "outcome-unknown");
    assert_eq!(result.code, 6);
    assert_eq!(outcome(&rtk_free(handle)), "malformed");
}

#[test]
fn client_free_cancels_connect_and_receive_waits_and_joins_the_driver() {
    use rtk_proto::{Frame, FrameTransport, MemoryTransport, TransportError};
    use rtk_sdk::Connector;
    use std::sync::{atomic::AtomicBool, mpsc};

    struct WaitingConnector {
        in_connect: bool,
        entered: mpsc::SyncSender<()>,
        dropped: Arc<AtomicBool>,
        peer: Option<MemoryTransport>,
    }
    impl Drop for WaitingConnector {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }
    struct WaitingTransport {
        inner: MemoryTransport,
        entered: mpsc::SyncSender<()>,
    }
    impl FrameTransport for WaitingTransport {
        fn max_frame_len(&self) -> usize {
            self.inner.max_frame_len()
        }
        async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
            self.inner.send(frame).await
        }
        async fn recv(&mut self) -> Result<Frame, TransportError> {
            let _ = self.entered.try_send(());
            self.inner.recv().await
        }
    }
    impl Connector for WaitingConnector {
        type Transport = WaitingTransport;
        async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
            if self.in_connect {
                self.entered.try_send(()).unwrap();
                return std::future::pending().await;
            }
            let (inner, peer) = MemoryTransport::pair(1, rtk_proto::MAX_FRAME_LEN);
            self.peer = Some(peer);
            Ok((
                WaitingTransport {
                    inner,
                    entered: self.entered.clone(),
                },
                None,
            ))
        }
    }
    let rt = runtime();
    let pki = common::system_pki();
    let member = rt.block_on(common::Member::enroll(&pki, 860, PrincipalKind::Human));
    for in_connect in [true, false] {
        let config = prepare_existing(member.endpoint.clone()).unwrap();
        let client = success(rtk_client_create(config));
        success(rtk_free(config));
        let (entered, ready) = mpsc::sync_channel(1);
        let dropped = Arc::new(AtomicBool::new(false));
        connect(
            client,
            WaitingConnector {
                in_connect,
                entered,
                dropped: dropped.clone(),
                peer: None,
            },
        )
        .unwrap();
        ready
            .recv_timeout(common::WAIT)
            .expect("driver reached its pending I/O");
        let (done, closed) = mpsc::sync_channel(1);
        let closer = std::thread::spawn(move || {
            done.send(rtk_free(client)).unwrap();
        });
        let result = closed
            .recv_timeout(Duration::from_secs(5))
            .expect("free wakes and joins pending I/O");
        closer.join().unwrap();
        success(result);
        assert!(
            dropped.load(Ordering::SeqCst),
            "connector was dropped before free returned"
        );
    }
}
