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
    Arc, Barrier,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use surface::{call, outcome, read, success, value};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[cfg(any(unix, windows))]
#[test]
fn c_abi_bootstraps_a_standalone_endpoint_from_a_state_directory() {
    let dir = rtk_testkit::private_tempdir().unwrap();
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

    let ca = rtk_testkit::TestCa::new();
    let connector_document = serde_json::to_vec(&json!({
        "endpoint":"wss://127.0.0.1:443/v1/ws",
        "ca":ca.cert_der().to_vec(),
        "addresses":["127.0.0.1"]
    }))
    .unwrap();
    // SAFETY: The document owns initialized immutable bytes for this synchronous call.
    let connector = success(unsafe {
        rtk_connector_wss(connector_document.as_ptr(), connector_document.len())
    });
    success(rtk_free(connector));

    let empty = [];
    // SAFETY: An empty initialized path is live for the synchronous call.
    assert_eq!(
        // SAFETY: The zero-length range is never accessed by the ABI.
        outcome(&unsafe { rtk_endpoint_open(empty.as_ptr(), 0) }),
        "malformed"
    );
    let nul = [b'x', 0, b'y'];
    // SAFETY: `nul` is initialized, immutable and live for the synchronous call.
    assert_eq!(
        // SAFETY: `nul` remains readable for the synchronous call.
        outcome(&unsafe { rtk_endpoint_open(nul.as_ptr(), nul.len()) }),
        "malformed"
    );
}

#[cfg(any(unix, windows))]
#[test]
fn c_abi_refuses_invalid_wss_provisioning() {
    let ca = rtk_testkit::TestCa::new();
    let valid = json!({
        "endpoint":"wss://127.0.0.1:443/v1/ws",
        "ca":ca.cert_der().to_vec(),
        "addresses":["127.0.0.1"]
    });
    let bytes = serde_json::to_vec(&valid).unwrap();
    // SAFETY: `bytes` owns initialized immutable JSON bytes throughout the call.
    let connector = success(unsafe { rtk_connector_wss(bytes.as_ptr(), bytes.len()) });
    success(rtk_free(connector));
    // A public broker needs neither: the public CAs vouch for it, at its name's public addresses.
    let public = json!({ "endpoint": "wss://broker.example/v1/ws", "ca": [], "addresses": [] });
    let bytes = serde_json::to_vec(&public).unwrap();
    // SAFETY: `bytes` owns initialized immutable JSON bytes throughout the call.
    let connector = success(unsafe { rtk_connector_wss(bytes.as_ptr(), bytes.len()) });
    success(rtk_free(connector));
    for (field, invalid) in [
        ("endpoint", json!("https://127.0.0.1:443/v1/ws")),
        ("endpoint", json!("wss://127.0.0.1:443/other")),
        ("addresses", json!(vec!["127.0.0.1"; 17])),
        ("ca", json!(vec![0; 64 * 1024 + 1])),
        ("ca", json!(["byte"])),
        ("unknown", json!(true)),
    ] {
        let mut document = valid.clone();
        document[field] = invalid;
        let bytes = serde_json::to_vec(&document).unwrap();
        // SAFETY: `bytes` owns initialized immutable JSON bytes throughout the call.
        let result = unsafe { rtk_connector_wss(bytes.as_ptr(), bytes.len()) };
        assert_eq!(outcome(&result), "malformed", "{field}");
        assert_eq!(result.code, 2);
        assert_eq!(result.value, 0);
    }
}

#[test]
fn grammar_operations_are_exercised_through_the_c_abi() {
    use rtk_policy::SpaceTemplate;
    use rtk_proto::{
        ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    };
    use rtk_sdk::{BrokerClient, OutboxId, SpaceKind};
    use rtk_types::{MessageRef, SpaceId, ThreadId};

    let rt = runtime();
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let (alice, bob, alice_driver, bob_driver, direct) = rt.block_on(async {
        let alice = common::Member::enroll(&pki, 870, PrincipalKind::Human).await;
        let bob = common::Member::enroll(&pki, 871, PrincipalKind::Human).await;
        common::introduce(&alice, &bob).await;
        let alice_driver = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let bob_driver = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        alice_driver.connected(common::WAIT).await.unwrap();
        bob_driver.connected(common::WAIT).await.unwrap();
        let direct = common::direct_space(&pki, &alice, &alice_driver, &bob).await;
        (alice, bob, alice_driver, bob_driver, direct)
    });

    let alice_config = prepare_existing(alice.endpoint.clone()).unwrap();
    let bob_config = prepare_existing(bob.endpoint.clone()).unwrap();
    let alice_client = success(rtk_client_create(alice_config));
    let bob_client = success(rtk_client_create(bob_config));
    success(rtk_free(alice_config));
    success(rtk_free(bob_config));

    let existing = value(
        alice_client,
        json!({
            "op":"open-direct",
            "template":pki.template(SpaceTemplate::Direct),
            "peer":bob.principal,
            "new":false,
            "note":null
        }),
    );
    assert_eq!(existing["state"], "existing");
    assert_eq!(existing["space"], serde_json::to_value(direct).unwrap());

    let proposed = value(
        alice_client,
        json!({
            "op":"open-direct",
            "template":pki.template(SpaceTemplate::Direct),
            "peer":bob.principal,
            "new":true,
            "note":"new topic"
        }),
    );
    assert_eq!(proposed["state"], "proposed");
    let proposed_space: SpaceId = serde_json::from_value(proposed["space"].clone()).unwrap();
    let proposed_invitation = proposed["invitation"].clone();

    let group: SpaceId = serde_json::from_value(value(
        alice_client,
        json!({
            "op":"create-space",
            "template":pki.template(SpaceTemplate::Team),
            "kind":SpaceKind::Group
        }),
    ))
    .unwrap();
    let invitation = value(
        alice_client,
        json!({"op":"invite", "space":group, "invitee":bob.principal}),
    );
    let offer = value(
        bob_client,
        json!({"op":"consider-invitation", "invitation":invitation}),
    );
    assert_eq!(offer["state"], "offer");
    let pending = value(alice_client, json!({"op":"admit", "offer":offer["offer"]}));
    let commit: OutboxId = serde_json::from_value(pending["commit"].clone()).unwrap();
    rt.block_on(alice_driver.wait_accepted(commit, common::WAIT))
        .unwrap();
    let welcome = value(
        alice_client,
        json!({
            "op":"welcome",
            "space":pending["space"],
            "admission_data":pending["admission_data"],
            "commit":pending["commit"]
        }),
    );
    let accepted: SpaceId = serde_json::from_value(value(
        bob_client,
        json!({"op":"accept-welcome", "welcome":welcome}),
    ))
    .unwrap();
    assert_eq!(accepted, group);
    rt.block_on(common::eventually(&bob.endpoint, || async {
        bob.endpoint.create_space_locator(group).await.is_ok()
    }));

    let thread: ThreadId = serde_json::from_value(value(
        alice_client,
        json!({"op":"create-thread", "space":group, "title":"ABI thread"}),
    ))
    .unwrap();
    let queued = call(
        alice_client,
        json!({"op":"send", "space":group, "thread":thread, "text":"ABI grammar"}),
    );
    assert_eq!(outcome(&queued), "durably-queued");
    let outbox: OutboxId = serde_json::from_value(read(queued.value)).unwrap();
    rt.block_on(alice_driver.wait_accepted(outbox, common::WAIT))
        .unwrap();
    let message: MessageRef =
        serde_json::from_value(value(alice_client, json!({"op":"sent-ref", "id":outbox}))).unwrap();
    rt.block_on(common::eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    }));
    let received = value(bob_client, json!({"op":"receive", "message":message}));
    assert_eq!(received["payload"]["text"]["text"], "ABI grammar");
    assert_eq!(received.get("shared"), Some(&serde_json::Value::Null));
    assert!(value(bob_client, json!({"op":"acknowledge", "message":message}),).is_null());
    let direct_thread = rt
        .block_on(alice.endpoint.space_info(direct))
        .unwrap()
        .main_thread;
    let mut expected_messages = vec![message];
    for (space, thread, text) in [
        (direct, direct_thread, "direct page one"),
        (group, thread, "group page two"),
        (direct, direct_thread, "direct page two"),
        (group, thread, "group page three"),
    ] {
        let queued = call(
            alice_client,
            json!({"op":"send", "space":space, "thread":thread, "text":text}),
        );
        assert_eq!(outcome(&queued), "durably-queued");
        let outbox: OutboxId = serde_json::from_value(read(queued.value)).unwrap();
        rt.block_on(alice_driver.wait_accepted(outbox, common::WAIT))
            .unwrap();
        let message: MessageRef =
            serde_json::from_value(value(alice_client, json!({"op":"sent-ref", "id":outbox})))
                .unwrap();
        rt.block_on(common::eventually(&bob.endpoint, || async {
            bob.endpoint.inbox_entry(message).await.unwrap().is_some()
        }));
        expected_messages.push(message);
    }
    // The public cursor follows the SDK's space-byte then sequence ordering.
    expected_messages.sort_by_key(|message| (*message.space.as_bytes(), message.seq));
    let mut after = None;
    let mut paged_messages = Vec::new();
    for page_len in [2, 2, 1, 0] {
        let page = value(bob_client, json!({"op":"inbox", "limit":2, "after":after}));
        let entries = page.as_array().unwrap();
        assert_eq!(entries.len(), page_len);
        for entry in entries {
            let message: MessageRef = serde_json::from_value(entry["message"].clone()).unwrap();
            paged_messages.push(message);
            after = Some(message);
        }
    }
    assert_eq!(paged_messages, expected_messages);
    let full_page = value(bob_client, json!({"op":"inbox", "limit":256}));
    assert_eq!(full_page.as_array().unwrap().len(), expected_messages.len());
    assert_eq!(
        outcome(&call(bob_client, json!({"op":"inbox", "limit":0}))),
        "malformed"
    );
    assert_eq!(
        outcome(&call(bob_client, json!({"op":"inbox", "limit":257}))),
        "malformed"
    );

    let set_contact = |mut manifest: ConsentManifest, decision: ConsentDecision| {
        manifest.version += 1;
        manifest.base_version = Some(manifest.version - 1);
        manifest.rules = manifest
            .rules
            .into_iter()
            .map(|rule| {
                if rule.action() == ConsentAction::Contact
                    && *rule.subject() == ConsentSubject::Anyone
                    && rule.scope() == ConsentScope::Global
                {
                    ConsentRule::new(
                        rule.subject().clone(),
                        rule.action(),
                        decision,
                        rule.ceiling(),
                        rule.scope(),
                        rule.expiry(),
                        rule.reveal(),
                        rule.bridge().cloned(),
                        rule.derivative().cloned(),
                    )
                    .unwrap()
                } else {
                    rule
                }
            })
            .collect();
        manifest
    };
    let manifest = rt
        .block_on(bob.endpoint.consent_manifest(bob.principal))
        .unwrap()
        .unwrap()
        .statement;
    let manifest = set_contact(manifest, ConsentDecision::Ask);
    rt.block_on(bob.endpoint.configure_consent(Some(manifest), None))
        .unwrap();
    let held = value(
        bob_client,
        json!({"op":"consider-invitation", "invitation":proposed_invitation}),
    );
    assert_eq!(held["state"], "held");
    let proposal = rt
        .block_on(bob.endpoint.airlock())
        .unwrap()
        .into_iter()
        .find(|item| item.space == proposed_space)
        .unwrap()
        .proposal;
    let rendered = rt.block_on(bob.endpoint.proposal(proposal)).unwrap();
    let projection = value(bob_client, json!({"op":"proposal", "id":proposal}));
    assert_eq!(projection["text"], rendered.text);
    assert_eq!(
        projection["digest"],
        serde_json::to_value(rendered.digest).unwrap()
    );

    let manifest = rt
        .block_on(bob.endpoint.consent_manifest(bob.principal))
        .unwrap()
        .unwrap()
        .statement;
    let manifest = set_contact(manifest, ConsentDecision::Deny);
    rt.block_on(bob.endpoint.configure_consent(Some(manifest), None))
        .unwrap();
    let denied = value(
        alice_client,
        json!({
            "op":"open-direct",
            "template":pki.template(SpaceTemplate::Direct),
            "peer":bob.principal,
            "new":true,
            "note":null
        }),
    );
    let declined = call(
        bob_client,
        json!({"op":"consider-invitation", "invitation":denied["invitation"]}),
    );
    let expected = rtk_types::Outcome::DeclinedByRecipientPolicy;
    assert_eq!(outcome(&declined), expected.to_string());
    assert_eq!(
        declined.code,
        u32::from(rtk_api::outcomes::exit_code(&expected))
    );

    success(rtk_free(alice_client));
    success(rtk_free(bob_client));
    rt.block_on(async {
        alice_driver.close().await;
        bob_driver.close().await;
    });
    drop(alice);
    drop(bob);
}

#[test]
fn failed_connect_validation_keeps_the_connector_handle_available() {
    use rtk_net::{Destination, Limits};
    use rtk_testkit::TestCa;
    let rt = runtime();
    let pki = common::system_pki();
    let member = rt.block_on(common::Member::enroll(&pki, 872, PrincipalKind::Human));
    let configuration = prepare_existing(member.endpoint.clone()).unwrap();
    let client = success(rtk_client_create(configuration));
    success(rtk_free(configuration));
    let ca = TestCa::new();
    let connector = prepare_connector(rtk_sdk::WssConnector::new(
        common::loopback_network(&ca, pki.clock.clone(), &[443]),
        Destination::parse("wss://127.0.0.1:443/").unwrap(),
        Limits::default(),
    ))
    .unwrap();

    assert_eq!(outcome(&rtk_client_connect(0, connector)), "malformed");
    success(rtk_client_connect(client, connector));
    success(rtk_free(connector));
    let duplicate = prepare_connector(rtk_sdk::WssConnector::new(
        common::loopback_network(&ca, pki.clock.clone(), &[443]),
        Destination::parse("wss://127.0.0.1:443/").unwrap(),
        Limits::default(),
    ))
    .unwrap();
    assert_eq!(
        outcome(&rtk_client_connect(client, duplicate)),
        "cas-conflict"
    );
    let configuration = prepare_existing(member.endpoint.clone()).unwrap();
    let second_client = success(rtk_client_create(configuration));
    success(rtk_free(configuration));
    success(rtk_client_connect(second_client, duplicate));
    success(rtk_free(duplicate));
    success(rtk_free(second_client));
    success(rtk_free(client));
}

#[test]
fn abi_calls_inside_a_tokio_context_fail_before_driving_the_client() {
    let rt = runtime();
    let pki = common::system_pki();
    let member = rt.block_on(common::Member::enroll(&pki, 873, PrincipalKind::Human));
    let configuration = prepare_existing(member.endpoint.clone()).unwrap();
    let client = success(rtk_client_create(configuration));
    success(rtk_free(configuration));
    let result = rt.block_on(async { call(client, json!({"op":"device"})) });
    assert_eq!(outcome(&result), "failed");
    success(rtk_free(client));
}

#[test]
fn concurrent_client_calls_report_overloaded_while_one_operation_is_admitted() {
    let rt = runtime();
    let pki = common::system_pki();
    let member = rt.block_on(common::Member::enroll(&pki, 874, PrincipalKind::Human));
    let space = rt.block_on(member.endpoint.create_space(
        pki.template(rtk_policy::SpaceTemplate::Solo),
        rtk_sdk::SpaceKind::Solo,
    ));
    let space = space.unwrap();
    let thread = rt
        .block_on(member.endpoint.space_info(space))
        .unwrap()
        .main_thread;
    let configuration = prepare_existing(member.endpoint.clone()).unwrap();
    let client = success(rtk_client_create(configuration));
    success(rtk_free(configuration));
    let request = Arc::new(
        serde_json::to_vec(&json!({
            "op":"send",
            "space":space,
            "thread":thread,
            "text":"x".repeat(MAX_BYTES - 2048)
        }))
        .unwrap(),
    );
    let mut saw_overloaded = false;
    for _ in 0..8 {
        let barrier = Arc::new(Barrier::new(3));
        let first_barrier = barrier.clone();
        let first_request = request.clone();
        let first = std::thread::spawn(move || {
            first_barrier.wait();
            // SAFETY: The shared request owns initialized immutable bytes through this call.
            unsafe { rtk_client_call(client, first_request.as_ptr(), first_request.len()) }
        });
        let second_barrier = barrier.clone();
        let second_request = request.clone();
        let second = std::thread::spawn(move || {
            second_barrier.wait();
            // SAFETY: The shared request owns initialized immutable bytes through this call.
            unsafe { rtk_client_call(client, second_request.as_ptr(), second_request.len()) }
        });
        barrier.wait();
        for result in [first.join().unwrap(), second.join().unwrap()] {
            if outcome(&result) == "overloaded" {
                saw_overloaded = true;
            } else if result.value != 0 {
                success(rtk_free(result.value));
            }
        }
        if saw_overloaded {
            break;
        }
    }
    assert!(saw_overloaded, "the client admitted every concurrent call");
    success(rtk_free(client));
}

#[test]
fn fresh_device_enrolls_through_handles_and_reopens_its_real_sqlite_store() {
    let pki = common::system_pki();
    let dir = rtk_testkit::private_tempdir().unwrap();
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
    let mut other = certificate.clone();
    other.device = rtk_types::DeviceId::from_bytes([88; 16]);
    assert_eq!(
        outcome(&call(
            client,
            json!({"op":"certify-device", "certificate":other})
        )),
        "policy-denied"
    );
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
                agent_of: None,
                may_add_agents: false,
                recovery_receipts: Vec::new(),
                external_roles: Vec::new(),
                enrollment_passkey: None,
                reissued: false,
                home_nonce: None,
                principal_id: principal,
                kind: PrincipalKind::Human,
                org: pki.org,
                handle: None,
                controller_set: Some(common::controllers(principal)),
                objection_windows: Default::default(),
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
    use rtk_proto::{ControlPayload, Payload, SecretEnvelope, SecretPayload};
    use rtk_sdk::{BrokerClient, Compose, SpaceKind};
    use rtk_types::{SecretHandle, SecretHandleId, SecretKind};
    let rt = runtime();
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let (alice, bob, a, b, space, message, control_message) = rt.block_on(async {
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
        let control_id = alice
            .endpoint
            .send(Compose::new(
                space,
                thread,
                Payload::Control(ControlPayload::Domain {
                    name: "ffi.control.canary".into(),
                    body: b"control canary material".to_vec(),
                }),
            ))
            .await
            .unwrap();
        a.wait_accepted(control_id, WAIT).await.unwrap();
        let control_message = alice.endpoint.sent_ref(control_id).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint
                .body(control_message)
                .await
                .unwrap()
                .payload
                .kind()
                == rtk_types::Kind::Control
        })
        .await;
        (alice, bob, a, b, space, message, control_message)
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
    let control = value(client, json!({"op":"receive", "message":control_message}));
    assert_eq!(
        control["payload"]["control"],
        json!({"kind":"domain", "name":"ffi.control.canary"})
    );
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
fn embedded_views_distinguish_the_author_from_the_member_who_shared() {
    use common::{Member, WAIT, eventually, introduce, join};
    use rtk_policy::SpaceTemplate;
    use rtk_proto::{Payload, TextPayload};
    use rtk_sdk::{BrokerClient, Compose, SpaceKind};
    use rtk_types::RequestId;

    let rt = runtime();
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let (newcomer, sender, author, original, sent_at, copy) = rt.block_on(async {
        let author = Member::enroll(&pki, 16001, PrincipalKind::Human).await;
        let sharer = Member::enroll(&pki, 16002, PrincipalKind::Human).await;
        let newcomer = Member::enroll(&pki, 16003, PrincipalKind::Human).await;
        introduce(&author, &sharer).await;
        introduce(&author, &newcomer).await;
        introduce(&sharer, &newcomer).await;
        let a = BrokerClient::start(author.endpoint.clone(), broker.connector());
        let s = BrokerClient::start(sharer.endpoint.clone(), broker.connector());
        let n = BrokerClient::start(newcomer.endpoint.clone(), broker.connector());
        for client in [&a, &s, &n] {
            client.connected(WAIT).await.unwrap();
        }
        let space = author
            .endpoint
            .create_named_space(
                pki.template(SpaceTemplate::Team),
                SpaceKind::Group,
                rtk_sdk::space_management::CreationOptions {
                    name: "shared history".into(),
                    policy: None,
                    confidentiality: rtk_types::Confidentiality::Sealed,
                    discoverability: rtk_types::Discoverability::Private,
                    default_burn: None,
                    retention: None,
                    group: rtk_mls::GroupPolicy {
                        history: rtk_mls::HistoryPolicy::ReShare,
                        ..Default::default()
                    },
                    witness_k: None,
                    kt_max_staleness: None,
                    verified_within: None,
                },
            )
            .await
            .unwrap();
        join(&pki, &author, &a, &sharer, space).await;
        common::confirm_growth(&author, space).await;
        let thread = author.endpoint.space_info(space).await.unwrap().main_thread;
        let text = Payload::Text(TextPayload {
            text: "original words".into(),
            supersedes: None,
        });
        let id = author
            .endpoint
            .send(Compose::new(space, thread, text))
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let original = author.endpoint.sent_ref(id).await.unwrap();
        let sent_at = broker
            .log(space)
            .await
            .into_iter()
            .find(|item| item.annotation.statement.seq == original.seq)
            .unwrap()
            .annotation
            .statement
            .delivered_at;
        eventually(&sharer.endpoint, || async {
            sharer
                .endpoint
                .inbox_entry(original)
                .await
                .unwrap()
                .is_some()
        })
        .await;
        join(&pki, &author, &a, &newcomer, space).await;
        eventually(&sharer.endpoint, || async {
            sharer
                .endpoint
                .space_info(space)
                .await
                .unwrap()
                .members
                .contains(&newcomer.principal)
        })
        .await;
        common::confirm_growth(&sharer, space).await;
        let id = sharer
            .endpoint
            .reshare(
                vec![original],
                [newcomer.principal].into(),
                RequestId::from_bytes([1; 16]),
                [1; 32],
            )
            .await
            .unwrap()[0];
        s.wait_accepted(id, WAIT).await.unwrap();
        let copy = sharer.endpoint.sent_ref(id).await.unwrap();
        eventually(&newcomer.endpoint, || async {
            newcomer.endpoint.inbox_entry(copy).await.unwrap().is_some()
        })
        .await;
        for client in [a, s, n] {
            client.close().await;
        }
        (
            newcomer,
            sharer.principal,
            author.principal,
            original,
            sent_at,
            copy,
        )
    });

    let config = prepare_existing(newcomer.endpoint.clone()).unwrap();
    let client = success(rtk_client_create(config));
    success(rtk_free(config));
    let inbox = value(client, json!({"op":"inbox"}));
    let entry = inbox
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["message"] == json!(copy))
        .unwrap();
    assert_eq!(entry["sender"], json!(sender));
    assert_ne!(sender, author);
    for op in ["receive", "take-view"] {
        let body = value(client, json!({"op":op, "message":copy}));
        assert_eq!(body["payload"]["text"]["text"], "original words");
        assert_eq!(
            body["shared"],
            json!({"original": original, "author": author,
            "sent_at": sent_at, "author_verified": true})
        );
        // The copy travels as an external payload even with a verified original.
        assert_eq!(
            body["lineage"],
            json!({"derived_from":[original], "trust_floor":"External"})
        );
    }
    success(rtk_free(client));
}

/// PRD §8.4: an app reads ahead without spending a view, takes it once, and shares the count with the
/// person's other device through the broker.
/// The broker's count of the views of `message`, which `principal`'s devices take between them (§8.4).
fn counts_views(
    pki: &common::Pki,
    broker: &common::SqliteBroker,
    message: rtk_types::MessageRef,
    principal: rtk_types::PrincipalId,
    class: &rtk_proto::HeaderBurnClass,
) {
    use rtk_broker::read_claim::{READ_CLAIM, ReadClaimGrant, ReadClaimRequest};
    use rtk_proto::Signed;
    use rtk_retention::{copy::ReadClaims, integrity::DeviceAuthority};
    let signer = pki.broker.clone();
    let count = std::sync::Mutex::new(ReadClaims::new(message, principal, class).unwrap());
    broker.answer(
        READ_CLAIM,
        Box::new(move |device, key, frame| {
            let asked: Signed<ReadClaimRequest> = rtk_codec::from_slice(&frame.body).unwrap();
            let receipt = asked.verify(&key).unwrap().receipt.clone();
            let mut count = count.lock().unwrap();
            count.recover_unconfirmed();
            count.claim(device).map_err(|error| error.outcome())?;
            let prior = count.clone();
            let devices = [(device, DeviceAuthority { principal, key })].into();
            count.record_attempt(&receipt, &devices).unwrap();
            let grant = Signed::sign(ReadClaimGrant { prior, receipt }, &signer).unwrap();
            Ok(rtk_codec::to_vec(&grant).unwrap())
        }),
    );
}

/// The Incident template keeps evidence for 30 days even when viewing it triggers a burn (§8.3).
#[test]
fn embedded_views_explain_when_hidden_evidence_is_deleted() {
    use common::{Member, WAIT, eventually, introduce};
    use rtk_env::{Clock, ManualClock, SystemClock};
    use rtk_proto::{HeaderBurnClass, Payload, TextPayload};
    use rtk_sdk::{BrokerClient, Compose};
    use rtk_types::{BurnClass, BurnTrigger};
    let rt = runtime();
    let now = SystemClock.now();
    let pki = common::Pki::new(Arc::new(ManualClock::new(now)));
    let broker = pki.sqlite_broker();
    let (bob, messages) = rt.block_on(async {
        let alice = Member::enroll(&pki, 883, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, 884, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = alice
            .endpoint
            .create_audited_space(
                pki.template(rtk_policy::SpaceTemplate::Incident),
                bob.principal,
            )
            .await
            .unwrap();
        common::join(&pki, &alice, &a, &bob, space).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let mut messages = Vec::new();
        for (op, trigger) in [
            ("take-view", BurnTrigger::ViewOnce),
            (
                "receive",
                BurnTrigger::AfterDuration {
                    after: DurationMs::from_days(30),
                },
            ),
        ] {
            let mut compose = Compose::new(
                space,
                thread,
                Payload::Text(TextPayload {
                    text: op.into(),
                    supersedes: None,
                }),
            );
            compose.burn = Some(HeaderBurnClass {
                triggers: BurnClass::new([trigger]),
                hide_until_floor: true,
            });
            let id = alice.endpoint.send(compose).await.unwrap();
            a.wait_accepted(id, WAIT).await.unwrap();
            let message = alice.endpoint.sent_ref(id).await.unwrap();
            eventually(&bob.endpoint, || async {
                bob.endpoint.inbox_entry(message).await.unwrap().is_some()
            })
            .await;
            messages.push((op, message));
        }
        a.close().await;
        b.close().await;
        (bob, messages)
    });
    let config = prepare_existing(bob.endpoint.clone()).unwrap();
    let client = success(rtk_client_create(config));
    success(rtk_free(config));
    for (op, message) in messages {
        let view = value(client, json!({"op":op, "message":message}));
        assert_eq!(view["payload"]["text"]["text"], op);
        assert_eq!(
            view["burn_label"],
            rtk_retention::derivatives::hide_until_floor_label(
                now.saturating_add(DurationMs::from_days(30))
            )
        );
    }
    success(rtk_free(client));
}

#[test]
fn an_embedded_app_takes_each_view_once_across_a_persons_devices() {
    use common::{Member, WAIT, eventually, introduce};
    use rtk_proto::{HeaderBurnClass, Payload, TextPayload};
    use rtk_sdk::{BrokerClient, Compose};
    use rtk_types::{BurnClass, BurnTrigger, MessageRef};
    let rt = runtime();
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let once = HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    };
    let two_reads = HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::AfterNReads { n: 2 }]),
        hide_until_floor: false,
    };
    let (alice, mut bob, phone, a, [alone, lost, copied, twice], shared) = rt.block_on(async {
        let alice = Member::enroll(&pki, 880, PrincipalKind::Human).await;
        let mut bob = Member::enroll(&pki, 881, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = common::direct_space(&pki, &alice, &a, &bob).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let send = async |text: &str, class: &HeaderBurnClass| -> MessageRef {
            let mut compose = Compose::new(
                space,
                thread,
                Payload::Text(TextPayload {
                    text: text.into(),
                    supersedes: None,
                }),
            );
            compose.burn = Some(class.clone());
            let id = alice.endpoint.send(compose).await.unwrap();
            a.wait_accepted(id, WAIT).await.unwrap();
            alice.endpoint.sent_ref(id).await.unwrap()
        };
        let alone = [
            send("for one device", &once).await,
            send("lost in a crash", &once).await,
            send("in a copy", &once).await,
            send("read twice", &two_reads).await,
        ];
        for message in alone {
            eventually(&bob.endpoint, || async {
                bob.endpoint.inbox_entry(message).await.unwrap().is_some()
            })
            .await;
        }
        let phone = bob.link_device(&pki, 882).await;
        introduce(&alice, &phone).await;
        let c = BrokerClient::start(phone.endpoint.clone(), broker.connector());
        c.connected(WAIT).await.unwrap();
        common::join(&pki, &alice, &a, &phone, space).await;
        let shared = send("for one of two devices", &once).await;
        counts_views(&pki, &broker, shared, bob.principal, &once);
        for endpoint in [&bob.endpoint, &phone.endpoint] {
            eventually(endpoint, || async {
                endpoint.inbox_entry(shared).await.unwrap().is_some()
            })
            .await;
        }
        b.close().await;
        c.close().await;
        (alice, bob, phone, a, alone, shared)
    });
    let open = |member: &Member| {
        let config = prepare_existing(member.endpoint.clone()).unwrap();
        let client = success(rtk_client_create(config));
        success(rtk_free(config));
        client
    };
    let receive = |message: MessageRef| json!({"op":"receive", "message":message});
    let take = |message: MessageRef| json!({"op":"take-view", "message":message});
    let waiting = json!({"state":"awaiting-view"});

    let client = open(&bob);
    for _ in 0..2 {
        assert_eq!(value(client, receive(alone)), waiting);
    }
    let view = value(client, take(alone));
    assert_eq!(view["payload"]["text"]["text"], "for one device");
    for again in [receive(alone), take(alone)] {
        assert_eq!(outcome(&call(client, again)), "view-consumed-unconfirmed");
    }
    assert!(value(client, json!({"op":"acknowledge", "message":alone})).is_null());
    for again in [receive(alone), take(alone)] {
        let gone = call(client, again);
        assert_ne!(gone.code, 0);
        assert_eq!(gone.value, 0);
    }

    for _ in 0..2 {
        assert_eq!(value(client, receive(twice)), waiting);
        let view = value(client, take(twice));
        assert_eq!(view["payload"]["text"]["text"], "read twice");
        for again in [receive(twice), take(twice)] {
            assert_eq!(outcome(&call(client, again)), "view-consumed-unconfirmed");
        }
        assert!(value(client, json!({"op":"acknowledge", "message":twice})).is_null());
    }
    for again in [receive(twice), take(twice)] {
        assert_eq!(outcome(&call(client, again)), "target-burned");
    }

    // A second app opens the store while the first has a view it did not acknowledge: to the store
    // that is the start after a crash. Neither shows that view again, nor one the other took.
    let shown = |client, message| value(client, take(message))["payload"]["text"]["text"].clone();
    assert_eq!(shown(client, lost), "lost in a crash");
    let before = bob.snapshot();
    rt.block_on(bob.reopen(&pki));
    let second = open(&bob);
    assert_eq!(value(client, receive(copied)), waiting);
    assert_eq!(shown(second, copied), "in a copy");
    for app in [client, second] {
        for message in [lost, copied] {
            for again in [receive(message), take(message)] {
                assert_eq!(outcome(&call(app, again)), "view-consumed-unconfirmed");
            }
        }
    }
    success(rtk_free(client));
    let client = second;

    // The count is the broker's: without a connection nothing is shown and nothing is spent.
    assert_eq!(outcome(&call(client, take(shared))), "target-unavailable");
    assert_eq!(value(client, receive(shared)), waiting);
    let other = open(&phone);
    connect(client, broker.connector()).unwrap();
    connect(other, broker.connector()).unwrap();
    // Until the connection stands, and as the header says, the same view is asked for again.
    let answered = |client| {
        let until = Instant::now() + common::WAIT;
        loop {
            let result = call(client, take(shared));
            if !["target-unavailable", "timed-out"].contains(&outcome(&result)) {
                return result;
            }
            assert!(Instant::now() < until, "{}", outcome(&result));
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let view = read(success(answered(client)));
    assert_eq!(view["payload"]["text"]["text"], "for one of two devices");
    assert_eq!(outcome(&answered(other)), "target-burned");
    assert_eq!(
        outcome(&call(client, take(shared))),
        "view-consumed-unconfirmed"
    );
    success(rtk_free(client));
    success(rtk_free(other));

    // A copy of the store from before the view cannot know of it, so it gives the content up.
    rt.block_on(bob.restore(&pki, &before));
    let restored = open(&bob);
    let gone = call(restored, take(copied));
    assert_ne!(gone.code, 0);
    assert_eq!(gone.value, 0);
    success(rtk_free(restored));
    rt.block_on(a.close());
    drop((alice, bob, phone));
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

use common as sdk;
#[path = "../../rtk-sdk/tests/common/large_cards.rs"]
mod large_cards;

#[test]
fn connected_abi_clients_admit_and_accept_with_stored_cards() {
    use rtk_sdk::{BrokerClient, OutboxId, SpaceKind};
    let rt = runtime();
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let (alice, bob, space) = rt.block_on(async {
        let alice = common::Member::enroll(&pki, 8850, PrincipalKind::Human).await;
        let bob = common::Member::enroll(&pki, 8851, PrincipalKind::Human).await;
        common::introduce(&alice, &bob).await;
        let driver = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        driver.connected(common::WAIT).await.unwrap();
        let space = alice
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                SpaceKind::Group,
            )
            .await
            .unwrap();
        let mut members = Vec::new();
        for seed in 8852..8856 {
            let member = common::Member::enroll(&pki, seed, PrincipalKind::Human).await;
            common::introduce(&alice, &member).await;
            let peer = BrokerClient::start(member.endpoint.clone(), broker.connector());
            peer.connected(common::WAIT).await.unwrap();
            common::join(&pki, &alice, &driver, &member, space).await;
            peer.close().await;
            members.push(member);
        }
        large_cards::grow(&pki, &alice.endpoint, &members).await;
        driver.close().await;
        (alice, bob, space)
    });
    let attach = |member: &common::Member| {
        let config = prepare_existing(member.endpoint.clone()).unwrap();
        let client = success(rtk_client_create(config));
        success(rtk_free(config));
        connect(client, broker.connector()).unwrap();
        client
    };
    let a = attach(&alice);
    let b = attach(&bob);
    let offer = rt.block_on(async {
        let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
        match bob.endpoint.consider_invitation(invitation).await.unwrap() {
            rtk_sdk::JoinDecision::Offer(offer) => *offer,
            _ => common::accept_from_airlock(&bob, space).await,
        }
    });
    let pending = value(a, json!({"op":"admit", "offer":offer}));
    let commit: OutboxId = serde_json::from_value(pending["commit"].clone()).unwrap();
    rt.block_on(common::eventually(&alice.endpoint, || async {
        matches!(
            alice.endpoint.outbox_status(commit).await,
            Ok(rtk_sdk::OutboxStatus::Accepted { .. })
        )
    }));
    let welcome = value(
        a,
        json!({"op":"welcome", "space":space, "commit":commit, "admission_data":pending["admission_data"]}),
    );
    assert!(!welcome["stored"].is_null());
    assert_eq!(
        value(b, json!({"op":"accept-welcome", "welcome":welcome})),
        json!(space)
    );
    assert_eq!(
        rt.block_on(bob.endpoint.space_info(space))
            .unwrap()
            .members
            .len(),
        6
    );
    success(rtk_free(b));
    success(rtk_free(a));
}
