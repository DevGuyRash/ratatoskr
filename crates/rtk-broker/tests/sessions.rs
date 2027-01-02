//! Session authentication on every path (§4.9), clone refusal (§4.4), edge hardening, the
//! absence of passwords (§4.8), and revocation enforced after its journal commit (§4.7). Every
//! scenario runs on SQLite and on PostgreSQL, over real TLS 1.3 on loopback.

mod common;

use std::time::Duration;

use common::*;
use rtk_broker::PROOF_HEADER;
use rtk_broker::config::Limits;
use rtk_broker::wire::{Accepted, AuthorityAck, RevokeSubmit};
use rtk_crypto::{KeyClass, OsRng, SigningKey};
use rtk_proto::{
    Frame, RevocationId, RevocationTarget, Scope, SendAccepted, SessionId, SessionResume,
    StateChange,
};
use rtk_types::{DurationMs, EffectClass, Generation, Outcome};
use tokio::io::AsyncReadExt;

on_both! {
    verification_and_new_connections_make_progress_together => cross_load;
    credential_handles_require_the_root_pinned_namespace => credential_namespaces;
    unsigned_mis_signed_replayed_or_foreign_batches_end_the_session => batch_proofs;
    https_requests_need_a_fresh_proof_inside_the_replay_window => https_proofs;
    a_nonce_is_remembered_while_its_proof_is_valid => nonce_memory;
    each_path_binds_the_session_its_own_way => channel_bindings;
    a_device_key_is_authenticated_by_its_principals_device_set => device_authentication;
    a_linked_device_outlives_the_key_and_the_device_that_linked_it => linked;
    two_live_copies_of_a_device_are_refused_but_a_reconnect_is_not => clones;
    hostile_and_slow_connections_are_dropped_while_others_continue => edge;
    https_holds_each_frame_to_the_frame_limit => https_frame_limit;
    an_established_websocket_keeps_its_place_under_the_connection_bound => connection_bound;
    retained_https_sessions_have_bounded_admission => session_bound;
    stalled_and_slow_http_ends_within_its_deadlines_and_at_shutdown => stalls;
    nothing_runs_on_a_session_after_it_ends => ended_sessions;
    closing_a_session_cancels_commands_waiting_for_the_space_fence => waiting_session;
    a_revoked_device_loses_its_sessions_and_its_claims => revocation;
    there_is_no_password_login => no_password;
}

/// §15.1. Keep both loads running until *both* have made progress. The watchdog
/// detects starvation. Report rates and handshake latency without treating a
/// shared CI host as reference hardware.
async fn cross_load(env: Env) {
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    use std::time::Instant;

    let broker = env.start(Start::default()).await;
    let mut clients = Vec::new();
    for _ in 0..4 {
        clients.push(Client::connect(broker.addr, &env.ca, &env.org.identity()).await);
    }
    let verified = AtomicU32::new(0);
    let connected = AtomicU32::new(0);
    let start = Instant::now();
    let done = || verified.load(Relaxed) >= 64 && connected.load(Relaxed) >= 16;
    let signatures = async {
        while !done() {
            futures::future::join_all(clients.iter_mut().map(|client| async move {
                let reply = client.call(&SessionResume::default()).await;
                open_or_refusal::<Accepted>(&reply).unwrap();
            }))
            .await;
            verified.fetch_add(4, Relaxed);
        }
    };
    let connections = async {
        let mut worst = Duration::ZERO;
        while !done() {
            let began = Instant::now();
            let streams =
                futures::future::join_all((0..4).map(|_| tls_connect(broker.addr, &env.ca))).await;
            worst = worst.max(began.elapsed());
            connected.fetch_add(4, Relaxed);
            drop(streams);
        }
        worst
    };
    let ((), worst) = tokio::time::timeout(WAIT, async { tokio::join!(signatures, connections) })
        .await
        .expect("both loads must progress concurrently");
    eprintln!(
        "{} TLS handshakes, slowest group of four {worst:?}, {:.1} verified batches/s",
        connected.load(Relaxed),
        f64::from(verified.load(Relaxed)) / start.elapsed().as_secs_f64()
    );
    drop(clients);
    broker.stop().await;
}

async fn waiting_session(env: Env) {
    use rtk_store::PrimaryStore;
    async fn exercise<P: PrimaryStore>(env: &Env, primary: P) {
        let broker = env.start(Start::default()).await;
        let id = env.org.identity();
        let mut https = Https::new(broker.addr, &env.ca);
        https.establish(&id).await.unwrap();
        let space = rtk_types::SpaceId::from_bytes(random16());
        let made = https
            .frames(vec![
                Frame::wrap(
                    1,
                    &rtk_broker::wire::SpaceCreate {
                        space,
                        epoch: 0,
                        policy: rtk_broker::SpacePolicy::new_private(id.principal),
                        retention: None,
                    },
                )
                .unwrap(),
            ])
            .await;
        let made: rtk_broker::wire::SpaceCreated = open_or_refusal(&made[0]).unwrap();
        let held = primary
            .sequenced(
                space,
                rtk_store::SequencerLease {
                    generation: made.generation,
                    holder: broker.id,
                },
            )
            .await
            .unwrap();
        let https = std::sync::Arc::new(https);
        let mut requests = Vec::new();
        for corr in 2..=3 {
            let request = Frame::wrap(
                corr,
                &message(&id, space, 0, &Spec::text(), b"must not commit"),
            )
            .unwrap();
            let client = https.clone();
            requests.push(tokio::spawn(
                async move { client.frames(vec![request]).await },
            ));
        }
        // The fence prevents either request from committing while the close is processed.
        tokio::time::sleep(Duration::from_millis(150)).await;
        https
            .frames(vec![
                Frame::wrap(4, &rtk_proto::SessionClose { reason: None }).unwrap(),
            ])
            .await;
        for request in requests {
            let answer = tokio::time::timeout(WAIT, request).await.unwrap().unwrap();
            assert!(
                answer
                    .iter()
                    .all(|frame| frame.open::<SendAccepted>().is_err())
            );
        }
        drop(held);
        let mut reconnected = Https::new(broker.addr, &env.ca);
        reconnected.establish(&id).await.unwrap();
        let records = reconnected
            .frames(vec![
                Frame::wrap(
                    5,
                    &rtk_proto::CursorRead {
                        space,
                        after: rtk_types::Seq(0),
                        max: 32,
                    },
                )
                .unwrap(),
            ])
            .await;
        assert!(
            records
                .iter()
                .all(|frame| frame.open::<rtk_proto::Deliver>().is_err()),
            "closed requests never enter the log"
        );
        let accepted = reconnected
            .frames(vec![
                Frame::wrap(
                    5,
                    &message(&id, space, 0, &Spec::text(), b"first committed send"),
                )
                .unwrap(),
            ])
            .await;
        let accepted: SendAccepted = open_or_refusal(&accepted[0]).unwrap();
        assert!(!accepted.deduplicated);
        broker.stop().await;
    }
    match env.backend {
        Backend::Sqlite => {
            exercise(
                &env,
                rtk_store::SqlitePrimaryStore::open(env.path(&Stores::main(&env).primary)).unwrap(),
            )
            .await
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            exercise(
                &env,
                rtk_store_pg::PostgresPrimaryStore::from_pool(
                    pg.pool(&Stores::main(&env).primary, 4),
                )
                .await
                .unwrap(),
            )
            .await;
        }
    }
}

async fn session_bound(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            limits: Limits {
                max_connections: 2,
                session_ttl_ms: 1_000,
                ..Limits::default()
            },
            ..Start::default()
        })
        .await;
    let mut first = Https::new(broker.addr, &env.ca);
    let mut second = Https::new(broker.addr, &env.ca);
    let mut excess = Https::new(broker.addr, &env.ca);
    first.establish(&env.org.identity()).await.unwrap();
    second.establish(&env.org.identity()).await.unwrap();
    assert_eq!(
        excess.establish(&env.org.identity()).await.err(),
        Some(Outcome::Overloaded)
    );
    first
        .frames(vec![
            Frame::wrap(1, &rtk_proto::SessionClose { reason: None }).unwrap(),
        ])
        .await;
    excess.establish(&env.org.identity()).await.unwrap();
    // Expiry reclaims admission even when a client never sends session.close.
    clock.advance(DurationMs::from_millis(1_001));
    let mut after_expiry = Https::new(broker.addr, &env.ca);
    after_expiry.establish(&env.org.identity()).await.unwrap();
    assert_eq!(
        second
            .authed("GET", "/v1/poll?wait_ms=1", Vec::new())
            .await
            .status,
        401
    );
    broker.stop().await;
}

/// A batch the session key did not sign, a replayed batch number, a batch naming another
/// session, and a frame sent without a batch are each refused and end their session; a healthy
/// session on the same broker is untouched (ID-4.9-SESSION).
async fn batch_proofs(env: Env) {
    let broker = env.start(Start::default()).await;
    let healthy_id = env.org.identity();
    let mut healthy = Client::connect(broker.addr, &env.ca, &healthy_id).await;
    let space = create_space(&mut healthy).await;

    let id = env.org.identity();
    let stranger = SigningKey::generate(&mut OsRng, KeyClass::Session);
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let frame = client.frame(&SessionResume::default());
    let bytes = client.batch_numbered(1, vec![frame], Some(&stranger));
    client.send_raw(bytes).await;
    assert_eq!(
        client.ended(WAIT).await,
        Some(Some(Outcome::SignatureInvalid))
    );

    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let frame = client.frame(&SessionResume::default());
    let corr = frame.corr;
    let bytes = client.batch(vec![frame]);
    client.send_raw(bytes.clone()).await;
    let reply = client.response(corr).await.unwrap();
    open_or_refusal::<Accepted>(&reply).unwrap();
    client.send_raw(bytes).await;
    assert_eq!(
        client.ended(WAIT).await,
        Some(Some(Outcome::SignatureInvalid)),
        "a replayed batch number is refused"
    );

    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let frame = client.frame(&SessionResume::default());
    let bytes = client.batch_for_session(SessionId::from_bytes(random16()), 1, vec![frame]);
    client.send_raw(bytes).await;
    assert_eq!(
        client.ended(WAIT).await,
        Some(Some(Outcome::SignatureInvalid))
    );

    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let unbatched = Frame::wrap(5, &SessionResume::default()).unwrap();
    client.send_raw(unbatched.encode().unwrap()).await;
    assert!(
        matches!(client.ended(WAIT).await, Some(Some(_))),
        "an unsigned frame is refused with a typed outcome"
    );

    let accepted = send_text(&mut healthy, space, 0, b"still here").await;
    assert!(!accepted.deduplicated);
    healthy.close().await;
    broker.stop().await;
}

/// HTTPS requests carry a session-key proof over method, path, body hash, timestamp and nonce:
/// a missing proof, a proof from another key, a reused nonce, a timestamp outside the replay
/// window, and a proof for another body, path or method are each refused with the same 401.
async fn https_proofs(env: Env) {
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut https = Https::new(broker.addr, &env.ca);
    let session = https.establish(&id).await.unwrap();
    let mut other = Https::new(broker.addr, &env.ca);
    other.establish(&env.org.identity()).await.unwrap();
    let body =
        rtk_codec::to_vec(&vec![Frame::wrap(1, &SessionResume::default()).unwrap()]).unwrap();
    let path = "/v1/frames";
    let refused_with = |reply: Reply| {
        assert_eq!(reply.status, 401);
        assert_eq!(reply.body, b"signature-invalid");
    };

    refused_with(https.request("POST", path, body.clone(), &[]).await);
    let foreign = other.proof_for(session, "POST", path, &body, now(), random16());
    refused_with(
        https
            .request("POST", path, body.clone(), &[(PROOF_HEADER, foreign)])
            .await,
    );
    let nonce = random16();
    let proof = https.proof("POST", path, &body, now(), nonce);
    let reply = https
        .request("POST", path, body.clone(), &[(PROOF_HEADER, proof.clone())])
        .await;
    assert_eq!(reply.status, 200, "a fresh proof is accepted");
    refused_with(
        https
            .request("POST", path, body.clone(), &[(PROOF_HEADER, proof)])
            .await,
    );
    let window = DurationMs::from_millis(Limits::default().replay_window_ms + 60_000);
    let stale = now().checked_sub(window).unwrap();
    let early = now().saturating_add(window);
    for at in [stale, early] {
        let proof = https.proof("POST", path, &body, at, random16());
        refused_with(
            https
                .request("POST", path, body.clone(), &[(PROOF_HEADER, proof)])
                .await,
        );
    }
    let proof = https.proof("POST", path, b"another body", now(), random16());
    refused_with(
        https
            .request("POST", path, body.clone(), &[(PROOF_HEADER, proof)])
            .await,
    );
    let proof = https.proof("POST", "/v1/poll", &body, now(), random16());
    refused_with(
        https
            .request("POST", path, body.clone(), &[(PROOF_HEADER, proof)])
            .await,
    );
    let proof = https.proof("GET", path, &body, now(), random16());
    refused_with(
        https
            .request("POST", path, body.clone(), &[(PROOF_HEADER, proof)])
            .await,
    );
    broker.stop().await;
}

/// A nonce stays remembered for as long as its proof could pass the replay window (T-SES-5): with
/// the session's nonce memory full of live nonces, a new request is refused `overloaded` with a
/// retry delay and a replay is still refused; once those proofs expire their nonces are
/// forgotten and new requests pass. A future-dated proof's nonce is kept until that proof
/// expires, not for one window from its arrival.
async fn nonce_memory(env: Env) {
    let window = 10_000;
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            limits: Limits {
                replay_window_ms: window,
                nonce_cache: 2,
                compute_threads: 2,
                ..Limits::default()
            },
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&env.org.identity()).await.unwrap();
    let body =
        rtk_codec::to_vec(&vec![Frame::wrap(1, &SessionResume::default()).unwrap()]).unwrap();
    let path = "/v1/frames";
    let send = |at: rtk_types::Timestamp, nonce: [u8; 16]| {
        let proof = https.proof("POST", path, &body, at, nonce);
        let https = &https;
        let body = body.clone();
        async move {
            https
                .request("POST", path, body, &[(PROOF_HEADER, proof)])
                .await
        }
    };

    let start = rtk_env::Clock::now(&*clock);
    let (a, b) = (random16(), random16());
    assert_eq!(send(start, a).await.status, 200);
    assert_eq!(send(start, b).await.status, 200);
    let full = send(start, random16()).await;
    assert_eq!(
        full.status, 429,
        "full of live nonces: back off, forget none"
    );
    assert_eq!(full.body, b"overloaded");
    let retry: u64 = full.headers["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        (1..=window / 1_000).contains(&retry),
        "retry after {retry}s"
    );
    let replay = send(start, a).await;
    assert_eq!(
        replay.status, 401,
        "a replay inside the window is still refused"
    );

    // Past the window both proofs are invalid, so their nonces are forgotten.
    clock.advance(DurationMs::from_millis(window + 1));
    let later = rtk_env::Clock::now(&*clock);
    assert_eq!(send(later, random16()).await.status, 200);
    // A proof dated just inside the window's future edge stays valid until then.
    let ahead = random16();
    let future = later.saturating_add(DurationMs::from_millis(window - 1_000));
    assert_eq!(send(future, ahead).await.status, 200);
    clock.advance(DurationMs::from_millis(window + 1));
    assert_eq!(
        send(future, ahead).await.status,
        401,
        "one window after its arrival the future-dated proof is still valid, and refused"
    );
    broker.stop().await;
}

/// Native direct TLS binds the proof to the connection's TLS exporter: a proof carrying another
/// connection's exporter, or none, is refused. A browser from an allowed origin has no exporter
/// to bind and is accepted only with a `host-trusting` device certificate; a disallowed origin
/// is refused before any session exists, on WSS and on HTTPS (with CORS for allowed origins).
async fn channel_bindings(env: Env) {
    let broker = env.start(Start::default()).await;
    let native = env.org.identity();
    for binding in [Binding::Wrong, Binding::None] {
        let (outcome, detail) =
            Client::establish_with(broker.addr, &env.ca, &native, binding, None)
                .await
                .err()
                .expect("invalid binding accepted");
        assert_eq!(outcome, Outcome::SignatureInvalid, "{binding:?}");
        assert!(detail.starts_with("session.ready after "), "{detail}");
        assert!(
            detail.contains("broker refused signature-invalid"),
            "{detail}"
        );
    }
    let refused = Client::establish(
        broker.addr,
        &env.ca,
        &native,
        Binding::Browser("https://app.example"),
    )
    .await
    .err();
    assert_eq!(
        refused,
        Some(Outcome::PolicyDenied),
        "a browser session is never certified native"
    );
    let page = env.org.browser();
    let refused = Client::establish(
        broker.addr,
        &env.ca,
        &page,
        Binding::Browser("https://evil.example"),
    )
    .await
    .err();
    assert_eq!(refused, Some(Outcome::PolicyDenied), "disallowed origin");
    let mut browser = Client::establish(
        broker.addr,
        &env.ca,
        &page,
        Binding::Browser("https://app.example"),
    )
    .await
    .unwrap();
    let space = create_space(&mut browser).await;
    send_text(&mut browser, space, 0, b"from a browser").await;
    browser.close().await;

    let first = Https::new(broker.addr, &env.ca)
        .request(
            "POST",
            "/v1/session/hello",
            Vec::new(),
            &[("origin", "https://app.example".into())],
        )
        .await;
    assert_eq!(first.status, 428);
    assert!(
        String::from_utf8(first.body)
            .unwrap()
            .contains("sealed content")
    );
    let other_page = env.org.browser();
    let mut https = Https::new(broker.addr, &env.ca).browser("https://app.example");
    https.establish(&other_page).await.unwrap();
    let reply = https.authed("GET", "/v1/poll?wait_ms=1", Vec::new()).await;
    assert_eq!(reply.status, 200);
    assert_eq!(
        reply.headers.get("access-control-allow-origin").unwrap(),
        "https://app.example"
    );
    let preflight = https
        .request("OPTIONS", "/v1/frames", Vec::new(), &[])
        .await;
    assert_eq!(preflight.status, 204);
    assert!(
        preflight
            .headers
            .get("access-control-allow-headers")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("rtk-proof")
    );
    let mut evil = Https::new(broker.addr, &env.ca).browser("https://evil.example");
    assert_eq!(
        evil.establish(&env.org.browser()).await.err(),
        Some(Outcome::PolicyDenied)
    );
    broker.stop().await;
}

/// A session is proof of possession of a device key the principal's admitted device set names
/// (§4.1, §4.3, §4.9). A public principal credential and a self-signed certificate prove nothing:
/// reusing a victim's credential with the victim's device ID and another key, or with a new
/// device ID, is refused `not-admitted`, on WSS and HTTPS, as is a certificate another org's
/// enrollment service signed for this org's principal. A human's devices are authenticated by
/// the KT device set the identity authority publishes, whoever admitted them (the device
/// itself, another device, the recovery signer), and an unlisted one is refused. A space's
/// roster binds each device to the key that was admitted: a re-keyed certificate for the same
/// device ID is not that member.
async fn device_authentication(env: Env) {
    let other_org = Org::new(false);
    let mut anchor = env.org.anchor.clone();
    // A bundle may contain another org's authority certificate. Its presence in the file
    // must not confer authority under this org's pinned root.
    anchor
        .authorities
        .extend(other_org.anchor.authorities.clone());
    let broker = env
        .start(Start {
            trust: Some(vec![anchor, other_org.anchor.clone()]),
            ..Start::default()
        })
        .await;
    let victim_id = env.org.identity();
    let member_id = env.org.identity();
    let mut victim = Client::connect(broker.addr, &env.ca, &victim_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let (space, _) = space_with(&mut victim, &mut [&mut member]).await;

    let attacker_key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let impostor = |device: rtk_types::DeviceId| Identity {
        principal: victim_id.principal,
        device,
        certificate: certificate(
            victim_id.principal,
            device,
            &attacker_key,
            rtk_proto::Admitter::Device(device),
            &attacker_key,
        ),
        key: attacker_key.clone(),
        credential: victim_id.credential.clone(),
    };
    let same_device = impostor(victim_id.device);
    let new_device = impostor(rtk_types::DeviceId::from_bytes(random16()));
    for id in [&same_device, &new_device] {
        assert_eq!(
            Client::establish(broker.addr, &env.ca, id, Binding::Exporter)
                .await
                .err(),
            Some(Outcome::NotAdmitted),
            "a self-signed certificate"
        );
        let mut https = Https::new(broker.addr, &env.ca);
        assert_eq!(https.establish(id).await.err(), Some(Outcome::NotAdmitted));
    }
    let cross_org = Identity {
        certificate: other_org.enrolled(
            victim_id.principal,
            victim_id.device,
            &attacker_key,
            rtk_types::ClientClass::Native,
        ),
        ..same_device.clone()
    };
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &cross_org, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted),
        "another org's enrollment service admits only its own principals"
    );
    let mut claimed = cross_org.certificate.statement.clone();
    claimed.admitted_by = rtk_proto::Admitter::OrgEnrollment(env.org.id);
    let false_issuer = Identity {
        certificate: other_org.sign_enrollment(claimed),
        ..same_device.clone()
    };
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &false_issuer, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted),
        "the device signer must be certified by the credential's org root"
    );
    let reply = member
        .call(&message(&member_id, space, 1, &Spec::text(), b"still ours"))
        .await;
    open_or_refusal::<SendAccepted>(&reply).unwrap();
    victim.close().await;

    // A human's devices: in the KT device set or not at all.
    let human = rtk_types::PrincipalId::from_bytes(random16());
    let credential = env.org.credential(human, rtk_proto::PrincipalKind::Human);
    let device = |key: &SigningKey, admitted_by, signer: &SigningKey| {
        let id = rtk_types::DeviceId::from_bytes(random16());
        let admitted_by = match admitted_by {
            None => rtk_proto::Admitter::Device(id),
            Some(admitter) => admitter,
        };
        Identity {
            principal: human,
            device: id,
            certificate: certificate(human, id, key, admitted_by, signer),
            key: key.clone(),
            credential: credential.clone(),
        }
    };
    let laptop_key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let laptop = device(&laptop_key, None, &laptop_key);
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &laptop, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted),
        "a first device is nobody's until the identity authority publishes it"
    );
    let phone_key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let phone = device(
        &phone_key,
        Some(rtk_proto::Admitter::Device(laptop.device)),
        &laptop_key,
    );
    let recovery = SigningKey::generate(&mut OsRng, KeyClass::RecoverySigner);
    let spare_key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let spare = device(
        &spare_key,
        Some(rtk_proto::Admitter::RecoverySigner(human)),
        &recovery,
    );
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(human),
            kt_entry_of(
                human,
                &credential,
                &[&laptop.certificate, &phone.certificate, &spare.certificate],
            ),
        )
        .await;
    // The person signs the first agent certificate. Only the authority may
    // confirm that this key belonged to the active approving device.
    let mut agent = env.org.identity();
    agent.certificate = certificate(
        agent.principal,
        agent.device,
        &agent.key,
        rtk_proto::Admitter::Device(laptop.device),
        &laptop_key,
    );
    let mut entry = kt_entry_of(agent.principal, &agent.credential, &[&agent.certificate]);
    let identifier = rtk_kt::LookupIdentifier::Principal(agent.principal);
    broker
        .running
        .kt_append(identifier.clone(), entry.clone())
        .await;
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &agent, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted)
    );
    let confirmation = rtk_proto::SponsoredAdmission::new(
        env.org.id,
        agent.credential.statement.kind,
        laptop_key.verifying_key(),
        agent.credential.statement.issued_at,
        &agent.certificate,
    )
    .unwrap();
    entry
        .attributes
        .push(rtk_kt::KtAttribute::SponsoredAdmission(Box::new(
            other_org.sign_as_authority(confirmation.clone()),
        )));
    broker
        .running
        .kt_append(identifier.clone(), entry.clone())
        .await;
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &agent, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted)
    );
    let mut changed = confirmation.clone();
    changed.certificate_digest[0] ^= 1;
    let approved =
        rtk_kt::KtAttribute::SponsoredAdmission(Box::new(env.org.sign_as_authority(confirmation)));
    for invalid in [
        vec![rtk_kt::KtAttribute::SponsoredAdmission(Box::new(
            env.org.sign_as_authority(changed),
        ))],
        vec![approved.clone(), approved.clone()],
    ] {
        entry.attributes = invalid;
        broker
            .running
            .kt_append(identifier.clone(), entry.clone())
            .await;
        assert_eq!(
            Client::establish(broker.addr, &env.ca, &agent, Binding::Exporter)
                .await
                .err(),
            Some(Outcome::NotAdmitted)
        );
    }
    entry.attributes = vec![approved];
    broker.running.kt_append(identifier, entry).await;
    Client::connect(broker.addr, &env.ca, &agent)
        .await
        .close()
        .await;

    let mut laptop_session = Client::connect(broker.addr, &env.ca, &laptop).await;
    let human_space = create_space(&mut laptop_session).await;
    let phone_session = Client::connect(broker.addr, &env.ca, &phone).await;
    phone_session.close().await;
    let spare_session = Client::connect(broker.addr, &env.ca, &spare).await;
    spare_session.close().await;
    let unlisted_key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let unlisted = device(&unlisted_key, None, &unlisted_key);
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &unlisted, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted),
        "a device the KT device set does not name"
    );
    let enrolled_human = Identity {
        certificate: env.org.enrolled(
            human,
            unlisted.device,
            &unlisted_key,
            rtk_types::ClientClass::Native,
        ),
        ..unlisted.clone()
    };
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &enrolled_human, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted),
        "the enrollment service admits agents and services, never a human"
    );
    laptop_session.close().await;

    // The KT now names the laptop with another key: a session with it authenticates, but the
    // space's roster still binds the laptop to the key it was admitted with.
    let rekeyed_key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let rekeyed = Identity {
        certificate: certificate(
            human,
            laptop.device,
            &rekeyed_key,
            rtk_proto::Admitter::Device(laptop.device),
            &rekeyed_key,
        ),
        key: rekeyed_key.clone(),
        ..laptop.clone()
    };
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(human),
            kt_entry_of(
                human,
                &credential,
                &[&rekeyed.certificate, &phone.certificate],
            ),
        )
        .await;
    let mut rekeyed_session = Client::connect(broker.addr, &env.ca, &rekeyed).await;
    let reply = rekeyed_session
        .call(&message(&rekeyed, human_space, 0, &Spec::text(), b"am I?"))
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::NotFound,
        "not the admitted member"
    );
    let read = rekeyed_session
        .call(&rtk_proto::CursorRead {
            space: human_space,
            after: rtk_types::Seq(0),
            max: 8,
        })
        .await;
    assert_eq!(refused(&read), Outcome::NotFound);
    rekeyed_session.close().await;
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &spare, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted),
        "a device the current device set dropped"
    );
    member.close().await;
    broker.stop().await;
}

/// A computer links two others, changes its key and is removed (§4.3, §4.5, §4.7). Those it linked
/// still connect after each step, until they are removed themselves.
async fn linked(env: Env) {
    let broker = env.start(Start::default()).await;
    let first = env.org.identity();
    let link = || {
        let mut device = env.org.device_of(first.principal);
        device.certificate = certificate(
            first.principal,
            device.device,
            &device.key,
            rtk_proto::Admitter::Device(first.device),
            &first.key,
        );
        device.credential = first.credential.clone();
        device
    };
    let (second, third) = (link(), link());
    let list = async |devices: &[&Identity]| {
        let certificates: Vec<_> = devices.iter().map(|device| &device.certificate).collect();
        broker
            .running
            .kt_append(
                rtk_kt::LookupIdentifier::Principal(first.principal),
                kt_entry_of(first.principal, &first.credential, &certificates),
            )
            .await;
    };
    let connects = async |device: &Identity| {
        let session = Client::connect(broker.addr, &env.ca, device).await;
        session.close().await;
    };
    let refused_now = async |device: &Identity| {
        Client::establish(broker.addr, &env.ca, device, Binding::Exporter)
            .await
            .err()
    };
    list(&[&first, &second, &third]).await;
    connects(&second).await;

    let key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let rotated = Identity {
        certificate: certificate(
            first.principal,
            first.device,
            &key,
            rtk_proto::Admitter::Device(first.device),
            &key,
        ),
        key: key.clone(),
        ..first.clone()
    };
    list(&[&rotated, &second, &third]).await;
    // KT lists statements. Re-signing the same statement with the signer's
    // later key must not replace the signature at admission.
    let mut wrong = second.clone();
    wrong.certificate =
        rtk_proto::Signed::sign(second.certificate.statement.clone(), &rotated.key).unwrap();
    assert_eq!(refused_now(&wrong).await, Some(Outcome::NotAdmitted));
    connects(&rotated).await;
    connects(&second).await;

    // Gone from the log is not yet removed: nothing then says that the signer was ever a device here.
    list(&[&second, &third]).await;
    assert_eq!(refused_now(&second).await, Some(Outcome::NotAdmitted));
    list(&[&rotated, &second, &third]).await;
    let mut session = Client::connect(broker.addr, &env.ca, &second).await;
    let mut remove = async |device: &Identity| {
        let revoke = RevokeSubmit {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Device {
                principal: first.principal,
                device: device.device,
            },
            compromised_since: None,
            requested_at: now(),
        };
        let _: AuthorityAck = open_or_refusal(&session.call(&revoke).await).unwrap();
    };
    remove(&rotated).await;
    list(&[&second, &third]).await;
    connects(&third).await;
    assert_eq!(refused_now(&wrong).await, Some(Outcome::NotAdmitted));
    assert_eq!(refused_now(&rotated).await, Some(Outcome::NotAdmitted));
    // The log may name a removed device a little longer. It is out all the same.
    remove(&third).await;
    assert_eq!(refused_now(&third).await, Some(Outcome::PolicyDenied));
    session.close().await;
    connects(&second).await;
    broker.stop().await;
}

/// Two live sessions presenting one device key are both closed with `device-duplicate`, and the
/// device stays refused (ID-4.4-CLONE). A reconnect after a dropped connection, or while the
/// earlier session no longer answers the broker's probe, is not a clone.
async fn clones(env: Env) {
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut first = Client::connect(broker.addr, &env.ca, &id).await;
    let copy = Client::establish(broker.addr, &env.ca, &id, Binding::Exporter)
        .await
        .err();
    assert_eq!(copy, Some(Outcome::DeviceDuplicate));
    assert_eq!(
        first.ended(WAIT).await,
        Some(Some(Outcome::DeviceDuplicate)),
        "both copies are told"
    );
    let again = Client::establish(broker.addr, &env.ca, &id, Binding::Exporter)
        .await
        .err();
    assert_eq!(again, Some(Outcome::DeviceDuplicate), "and stay refused");
    broker.stop().await;
    let broker = env.start(Start::default()).await;
    let after_restart = Client::establish(broker.addr, &env.ca, &id, Binding::Exporter)
        .await
        .err();
    assert_eq!(
        after_restart,
        Some(Outcome::DeviceDuplicate),
        "even after a restart, until the device is revoked"
    );

    // A dropped connection and an immediate reconnect.
    let id = env.org.identity();
    let client = Client::connect(broker.addr, &env.ca, &id).await;
    client.abort();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;

    // A session whose endpoint stopped reading (it cannot answer the probe) is ended in favor
    // of the new one.
    let space = create_space(&mut client).await;
    resume(&mut client, space, 0).await;
    let mut writer = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let writer_id = writer.id.clone();
    add_members(&mut client, space, 0, &[&writer_id]).await;
    for i in 0..40u8 {
        send_text(&mut writer, space, 1, &[i]).await;
    }
    let mut replacement = Client::connect(broker.addr, &env.ca, &id).await;
    resume(&mut replacement, space, 0).await;
    assert_eq!(
        client.ended(WAIT).await,
        Some(Some(Outcome::TimedOut)),
        "the silent session was ended, not called a clone"
    );
    let accepted = send_text(&mut replacement, space, 1, b"still mine").await;
    assert!(!accepted.deduplicated);

    replacement.close().await;
    writer.close().await;
    broker.stop().await;
}

/// Edge hardening (ID-4.9-EDGE): an oversized frame, a connection that never completes its
/// TLS handshake, one that never sends a request, one that never establishes a session, a TLS
/// 1.2-only client, and a client that stops reading are each dropped, while an established
/// session keeps sending and receiving throughout.
async fn edge(env: Env) {
    let limits = Limits {
        max_frame_bytes: 64 * 1024,
        write_timeout_ms: 1_500,
        compute_threads: 2,
        ..Limits::default()
    };
    // Use the deployment handshake deadline for real logins, including durable
    // session setup. Allow one second for the client to observe the close.
    let close_by = Duration::from_millis(limits.handshake_timeout_ms) + Duration::from_secs(1);
    let broker = env
        .start(Start {
            limits,
            ..Start::default()
        })
        .await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let slow_id = env.org.identity();
    let mut slow = Client::connect_slow(broker.addr, &env.ca, &slow_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob, &mut slow]).await;

    let mut oversized = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    oversized.try_send_raw(vec![0u8; 100 * 1024]).await;
    assert!(
        oversized.ended(WAIT).await.is_some(),
        "oversized frame drops"
    );

    let silent_tcp = async {
        let mut stream = tokio::net::TcpStream::connect(broker.addr).await.unwrap();
        let closed = tokio::time::timeout(close_by, stream.read(&mut [0; 64]))
            .await
            .expect("the handshake deadline closes a silent connection");
        assert!(matches!(closed, Ok(0) | Err(_)));
    };
    let silent_tls = async {
        let mut stream = tls_connect(broker.addr, &env.ca).await;
        let closed = tokio::time::timeout(close_by, stream.read(&mut [0; 64]))
            .await
            .expect("the header deadline closes a connection that sends no request");
        assert!(matches!(closed, Ok(0) | Err(_)));
    };
    let silent_ws = async {
        let tls = tls_connect(broker.addr, &env.ca).await;
        let (mut ws, _) = tokio_tungstenite::client_async("wss://localhost/v1/ws", tls)
            .await
            .unwrap();
        let (outcome, detail) = tokio::time::timeout(
            close_by,
            session_reply::<rtk_proto::Signed<rtk_proto::BrokerChallenge>>(&mut ws),
        )
        .await
        .expect("the session establishment deadline closes an idle WebSocket")
        .expect_err("idle socket received a challenge");
        assert_eq!(outcome, Outcome::TargetUnavailable);
        assert!(detail.starts_with("session.challenge after "), "{detail}");
        assert!(detail.contains(": transport "), "{detail}");
    };
    tokio::join!(silent_tcp, silent_tls, silent_ws);

    // A TLS 1.2 ClientHello (no supported_versions extension) is refused with an alert.
    let mut legacy = tokio::net::TcpStream::connect(broker.addr).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut legacy, &tls12_client_hello())
        .await
        .unwrap();
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), legacy.read_to_end(&mut answer)).await;
    assert!(
        answer.is_empty() || answer[0] == 0x15,
        "TLS 1.2 gets an alert or a closed connection, never a ServerHello"
    );

    // 0-RTT: the broker issues no session tickets, so a client willing to send early data never
    // has a session to resume, and every handshake is a full one.
    let mut config = env.ca.client_config();
    config.enable_early_data = true;
    let config = std::sync::Arc::new(config);
    for _ in 0..2 {
        let tcp = tokio::net::TcpStream::connect(broker.addr).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(config.clone())
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let connection = tls.get_ref().1;
        assert_eq!(
            connection.handshake_kind(),
            Some(rustls::HandshakeKind::Full),
            "no resumption, so no early data"
        );
        assert!(!connection.is_early_data_accepted());
        tokio::io::AsyncWriteExt::write_all(
            &mut tls,
            b"GET /v1/operator-statement HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut response = Vec::new();
        let _ = tls.read_to_end(&mut response).await;
        assert!(response.starts_with(b"HTTP/1.1 200"));
    }

    // The slow member stops reading while 300 large messages flow: the broker drops it after
    // its write deadline instead of stalling the space, while Bob reads along.
    let reader = tokio::spawn(async move {
        let got = items(&mut bob, 300, WAIT).await;
        (bob, got)
    });
    let payload = vec![9u8; 32 * 1024];
    let mut last = 0;
    for i in 0..300u32 {
        let mut body = payload.clone();
        body[..4].copy_from_slice(&i.to_be_bytes());
        last = send_text(&mut alice, space, 1, &body)
            .await
            .annotation
            .statement
            .seq
            .0;
    }
    let (mut bob, at_bob) = reader.await.unwrap();
    assert_eq!(at_bob.last().map(Item::seq), Some(last), "others keep up");
    // Twice the write deadline passes with the slow client's buffers full.
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    assert!(
        slow.ended(WAIT).await.is_some(),
        "the slow client was dropped"
    );
    let accepted: SendAccepted = open_or_refusal(
        &bob.call(&message(&bob_id, space, 1, &Spec::text(), b"after"))
            .await,
    )
    .unwrap();
    assert!(!accepted.deduplicated);

    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// The frame limit binds on every transport (ID-4.9-EDGE): a frame over it is refused on HTTPS
/// even when the request body is well under the body limit, as on WSS, and nothing in that
/// request is dispatched; frames within the limit are served.
async fn https_frame_limit(env: Env) {
    let limits = Limits {
        max_frame_bytes: 64 * 1024,
        compute_threads: 2,
        ..Limits::default()
    };
    let broker = env
        .start(Start {
            limits,
            ..Start::default()
        })
        .await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    bob.close().await;

    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&bob_id).await.unwrap();
    let small = Frame::wrap(
        1,
        &message(&bob_id, space, 1, &Spec::text(), b"within the limit"),
    )
    .unwrap();
    let large = Frame::wrap(
        2,
        &message(&bob_id, space, 1, &Spec::text(), &vec![7u8; 100 * 1024]),
    )
    .unwrap();
    let reply = https
        .authed(
            "POST",
            "/v1/frames",
            rtk_codec::to_vec(&vec![small.clone(), large]).unwrap(),
        )
        .await;
    assert_eq!(reply.status, 413, "a frame over the limit is refused");
    assert!(
        items(&mut alice, 1, QUIET).await.is_empty(),
        "nothing in the refused request was sequenced"
    );
    let answers = https.frames(vec![small]).await;
    open_or_refusal::<SendAccepted>(&answers[0]).unwrap();
    let got = items(&mut alice, 1, WAIT).await;
    assert_eq!(got[0].body(), Some(b"within the limit".to_vec()));
    alice.close().await;
    broker.stop().await;
}

/// Whether the broker admits a new connection now: a TLS handshake and one request answered.
async fn admitted(addr: std::net::SocketAddr, ca: &rtk_testkit::TestCa) -> bool {
    let attempt = async {
        let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
        let mut tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(ca.client_config()))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .ok()?;
        tokio::io::AsyncWriteExt::write_all(
            &mut tls,
            b"GET /v1/operator-statement HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
        )
        .await
        .ok()?;
        let mut response = Vec::new();
        let _ = tls.read_to_end(&mut response).await;
        Some(response.starts_with(b"HTTP/1.1 200"))
    };
    tokio::time::timeout(Duration::from_secs(10), attempt)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

/// The connection bound counts an upgraded WebSocket for its whole life (ID-4.9-EDGE): with room
/// for one connection, an established WSS session keeps the place after its HTTP upgrade, so a
/// second connection is refused at once; when the session ends the place is free again.
async fn connection_bound(env: Env) {
    let broker = env
        .start(Start {
            limits: Limits {
                max_connections: 1,
                compute_threads: 2,
                ..Limits::default()
            },
            ..Start::default()
        })
        .await;
    assert!(admitted(broker.addr, &env.ca).await, "room for one");
    let alice_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    create_space(&mut alice).await;
    assert!(
        !admitted(broker.addr, &env.ca).await,
        "the established session holds the only place"
    );
    alice.close().await;
    let deadline = tokio::time::Instant::now() + WAIT;
    while !admitted(broker.addr, &env.ca).await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the place is released when the session ends"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    broker.stop().await;
}

/// Bounded waits on every HTTP path (ID-4.9-EDGE): a request that declares a body and withholds
/// it is answered `408` and its connection closed within the idle deadline; an event-stream
/// reader that stops reading is dropped after the write deadline; at shutdown nothing waits on a
/// silent connection, a stalled handshake, request or body, or an unestablished WebSocket, and
/// no broker task is left; and a start that fails (its address is taken) leaves no task behind.
async fn stalls(env: Env) {
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let alive = || {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    };
    let before = alive();
    let refused = env
        .try_start(Start {
            listen: Some(occupied.local_addr().unwrap()),
            ..Start::default()
        })
        .await;
    assert!(refused.is_err(), "the address is taken");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while alive() > before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "a failed start left {} tasks running",
            alive() - before
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(occupied);

    let broker = env
        .start(Start {
            limits: Limits {
                idle_timeout_ms: 1_000,
                write_timeout_ms: 1_000,
                compute_threads: 2,
                ..Limits::default()
            },
            ..Start::default()
        })
        .await;
    let mut withheld = tls_connect(broker.addr, &env.ca).await;
    tokio::io::AsyncWriteExt::write_all(
        &mut withheld,
        b"POST /v1/frames HTTP/1.1\r\nhost: localhost\r\ncontent-length: 1000\r\n\r\n",
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), withheld.read_to_end(&mut response))
        .await
        .expect("the stalled request's connection closes")
        .ok();
    assert!(
        response.starts_with(b"HTTP/1.1 408"),
        "{}",
        String::from_utf8_lossy(&response)
    );

    // An event-stream reader that stops reading.
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    bob.close().await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&bob_id).await.unwrap();
    https
        .frames(vec![
            Frame::wrap(
                1,
                &SessionResume {
                    cursors: vec![rtk_proto::Cursor {
                        space,
                        after: rtk_types::Seq(0),
                    }],
                },
            )
            .unwrap(),
        ])
        .await;
    let mut stream = tls_connect_buffered(broker.addr, &env.ca, Some(4_096)).await;
    let proof = https.proof("GET", "/v1/events", &[], now(), random16());
    tokio::io::AsyncWriteExt::write_all(
        &mut stream,
        format!("GET /v1/events HTTP/1.1\r\nhost: localhost\r\n{PROOF_HEADER}: {proof}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    for i in 0..200u32 {
        let mut body = vec![5u8; 32 * 1024];
        body[..4].copy_from_slice(&i.to_be_bytes());
        send_text(&mut alice, space, 1, &body).await;
    }
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    let mut drained = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut drained))
        .await
        .expect("the broker dropped the reader that stopped reading")
        .ok();
    alice.close().await;
    broker.stop().await;

    // Shutdown with every kind of stalled connection open.
    let broker = env.start(Start::default()).await;
    let _silent = tokio::net::TcpStream::connect(broker.addr).await.unwrap();
    let _no_request = tls_connect(broker.addr, &env.ca).await;
    let mut no_body = tls_connect(broker.addr, &env.ca).await;
    tokio::io::AsyncWriteExt::write_all(
        &mut no_body,
        b"POST /v1/session/hello HTTP/1.1\r\nhost: localhost\r\ncontent-length: 64\r\n\r\n",
    )
    .await
    .unwrap();
    let tls = tls_connect(broker.addr, &env.ca).await;
    let (_unestablished, _) = tokio_tungstenite::client_async("wss://localhost/v1/ws", tls)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = tokio::time::Instant::now();
    broker.stop().await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "shutdown waited {:?} on stalled connections",
        started.elapsed()
    );
}

/// A session's requests run only while it lasts (§4.9): in an HTTPS batch, a request after a
/// `session.close` is not run and the batch ends with the close; in a WSS batch, a request after
/// the caller's own revocation is not run and the connection closes `policy-denied`. The closed
/// HTTPS session is gone for later requests.
async fn ended_sessions(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&alice_id).await.unwrap();
    let first = rtk_types::SpaceId::from_bytes(random16());
    let create = |space| rtk_broker::wire::SpaceCreate {
        space,
        epoch: 0,
        policy: rtk_broker::SpacePolicy::new_private(alice_id.principal),
        retention: None,
    };
    let answers = https
        .frames(vec![
            Frame::wrap(1, &rtk_proto::SessionClose { reason: None }).unwrap(),
            Frame::wrap(2, &create(first)).unwrap(),
        ])
        .await;
    assert!(
        answers
            .iter()
            .all(|frame| frame.open::<rtk_broker::wire::SpaceCreated>().is_err()),
        "nothing after the close ran: {answers:?}"
    );
    assert!(
        answers
            .iter()
            .any(|frame| frame.open::<rtk_proto::SessionClose>().is_ok()),
        "the batch ends with the close"
    );
    let gone = https
        .authed(
            "POST",
            "/v1/frames",
            rtk_codec::to_vec(&vec![Frame::wrap(3, &create(first)).unwrap()]).unwrap(),
        )
        .await;
    assert_eq!(gone.status, 401, "the closed session is gone");

    let laptop_id = env.org.identity();
    let mut laptop = Client::connect(broker.addr, &env.ca, &laptop_id).await;
    let second = rtk_types::SpaceId::from_bytes(random16());
    let revoke = laptop.frame(&RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: laptop_id.principal,
            device: laptop_id.device,
        },
        compromised_since: None,
        requested_at: now(),
    });
    let corr = revoke.corr;
    let after = laptop.frame(&rtk_broker::wire::SpaceCreate {
        space: second,
        epoch: 0,
        policy: rtk_broker::SpacePolicy::new_private(laptop_id.principal),
        retention: None,
    });
    laptop.send_frames(vec![revoke, after]).await;
    let ack = laptop
        .response(corr)
        .await
        .expect("the revocation is acknowledged");
    open_or_refusal::<AuthorityAck>(&ack).unwrap();
    assert_eq!(
        laptop.ended(WAIT).await,
        Some(Some(Outcome::PolicyDenied)),
        "the revoked session closes before the next request runs"
    );

    // Neither space exists: another principal can create both.
    let bob_id = env.org.identity();
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    for space in [first, second] {
        let reply = bob
            .call(&rtk_broker::wire::SpaceCreate {
                space,
                epoch: 0,
                policy: rtk_broker::SpacePolicy::new_private(bob_id.principal),
                retention: None,
            })
            .await;
        open_or_refusal::<rtk_broker::wire::SpaceCreated>(&reply).unwrap();
    }
    bob.close().await;
    broker.stop().await;
}

/// Revoking a device (ID-4.7-REVOKE) is acknowledged once its journal append is durable and
/// applied, then enforced: the device's live session ends, it cannot open another, and its
/// claim is fenced so another member takes the request at the next claim generation. A
/// revocation request whose time is outside the replay window is refused as stale.
async fn revocation(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut laptop = Client::connect(broker.addr, &env.ca, &laptop_id).await;
    let mut phone = Client::connect(broker.addr, &env.ca, &phone_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut laptop, &mut phone]).await;
    let request = request_and_claim(&mut phone, space, EffectClass::E3).await;

    let stale = RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target: RevocationTarget::Device {
            principal: laptop_id.principal,
            device: phone_id.device,
        },
        compromised_since: None,
        requested_at: now()
            .checked_sub(DurationMs::from_millis(3_600_000))
            .unwrap(),
    };
    assert_eq!(
        refused(&laptop.call(&stale).await),
        Outcome::PolicyInputStale
    );
    let revoke = RevokeSubmit {
        requested_at: now(),
        ..stale
    };
    let ack: AuthorityAck = open_or_refusal(&laptop.call(&revoke).await).unwrap();
    assert!(!ack.deduplicated);
    let scope = SqlParam::Bytes(rtk_codec::to_vec(&Scope::Principal(laptop_id.principal)).unwrap());
    assert_eq!(
        env.query_count(
            Db::Authority,
            "SELECT count(*) FROM journal_entries WHERE scope = $1",
            std::slice::from_ref(&scope),
        )
        .await,
        1,
        "durable in the authority journal when acknowledged"
    );
    assert_eq!(
        env.query_count(
            Db::Primary,
            "SELECT count(*) FROM journal_progress WHERE kind = 'authority' AND scope = $1 AND position = 1",
            &[scope],
        )
        .await,
        1,
        "and applied to the primary"
    );
    assert_eq!(
        phone.ended(WAIT).await,
        Some(Some(Outcome::PolicyDenied)),
        "its session ends"
    );
    assert_eq!(
        Client::establish(broker.addr, &env.ca, &phone_id, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::PolicyDenied),
        "and it cannot open another"
    );
    let takeover = Spec::claim(request, StateChange::Claim, Generation(2));
    let reply = owner
        .call(&message(&owner_id, space, 1, &takeover, b"takeover"))
        .await;
    open_or_refusal::<SendAccepted>(&reply).expect("the revoked holder's claim is fenced");
    send_text(&mut laptop, space, 1, b"the laptop keeps working").await;

    owner.close().await;
    laptop.close().await;
    broker.stop().await;
}

/// No password endpoint exists (§4.8): every password-shaped path gets the uniform not-found,
/// byte for byte the response for any unknown path.
async fn no_password(env: Env) {
    let broker = env.start(Start::default()).await;
    let https = Https::new(broker.addr, &env.ca);
    let unknown = https
        .request("GET", "/v1/no-such-thing", Vec::new(), &[])
        .await;
    assert_eq!(unknown.status, 404);
    for (method, path) in [
        ("POST", "/v1/login"),
        ("POST", "/v1/session/password"),
        ("POST", "/v1/auth/password"),
        ("GET", "/login"),
        ("POST", "/v1/opaque/login"),
    ] {
        let body = br#"{"user":"alice","password":"hunter2"}"#.to_vec();
        let reply = https.request(method, path, body, &[]).await;
        assert_eq!(reply.status, unknown.status, "{path}");
        assert_eq!(reply.body, unknown.body, "{path}");
        let mut headers = reply.headers.clone();
        let mut expected = unknown.headers.clone();
        headers.remove("date");
        expected.remove("date");
        assert_eq!(headers, expected, "{path}");
    }
    broker.stop().await;
}

/// A minimal TLS 1.2 ClientHello: version 1.2, two TLS 1.2 cipher suites, no extensions.
fn tls12_client_hello() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2f, 0x00, 0x9c]);
    body.extend_from_slice(&[0x01, 0x00]);
    let mut handshake = vec![0x01, 0x00, 0x00, body.len() as u8];
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01, 0x00, handshake.len() as u8];
    record.extend_from_slice(&handshake);
    record
}

async fn credential_namespaces(env: Env) {
    let broker = env.start(Start::default()).await;
    let mut id = env.org.identity();
    id.credential.statement.handle = Some("alice@example.test".into());
    id.credential = env.org.sign_credential(id.credential.statement.clone());
    let mut valid = Https::new(broker.addr, &env.ca);
    assert!(valid.establish(&id).await.is_ok());
    let mut foreign = env.org.identity();
    foreign.credential.statement.handle = Some("alice@foreign.test".into());
    foreign.credential = env
        .org
        .sign_credential(foreign.credential.statement.clone());
    let mut rejected = Https::new(broker.addr, &env.ca);
    assert_eq!(
        rejected.establish(&foreign).await,
        Err(Outcome::NotAdmitted)
    );
    broker.stop().await;
    let mut anchor = env.org.anchor.clone();
    anchor.namespace = None;
    let broker = env
        .start(Start {
            trust: Some(vec![anchor]),
            ..Start::default()
        })
        .await;
    let mut unpinned = Https::new(broker.addr, &env.ca);
    assert_eq!(unpinned.establish(&id).await, Err(Outcome::NotAdmitted));
    broker.stop().await;
}

on_both! {
    creation_retry_requires_the_roster_identity => creation_retry;
    native_startup_compares_generation_before_overwriting_it => native_startup;
    commits_that_wait_for_a_device_explain_its_epoch_and_those_it_read_do_not => waiting_commits;
    a_device_that_did_more_than_the_broker_knows_is_told_so => forgotten_device;
}

fn other_callers(env: &Env, id: &Identity) -> [Identity; 2] {
    let mut other = env.org.identity();
    other.key = id.key.clone();
    [other, env.org.device_of(id.principal)].map(|mut caller| {
        caller.device = id.device;
        caller.certificate = env.org.enrolled(
            caller.principal,
            id.device,
            &caller.key,
            rtk_types::ClientClass::Native,
        );
        caller
    })
}

async fn creation_retry(env: Env) {
    use rtk_broker::wire::{SpaceCreate, SpaceCreated};
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let create = SpaceCreate {
        space: create_space(&mut owner).await,
        epoch: 0,
        policy: rtk_broker::SpacePolicy::new_private(id.principal),
        retention: None,
    };
    open_or_refusal::<SpaceCreated>(&owner.call(&create).await).unwrap();
    owner.close().await;
    for other in other_callers(&env, &id) {
        let mut caller = Client::connect(broker.addr, &env.ca, &other).await;
        assert_eq!(
            open_or_refusal::<SpaceCreated>(&caller.call(&create).await).err(),
            Some(Outcome::PolicyDenied)
        );
        caller.close().await;
    }
    broker.stop().await;
}

/// PRD §4.6, §19. A broker that was put back from a copy may know neither the device nor a space it
/// joined since. It says so, for its other spaces to be compared all the same.
async fn forgotten_device(env: Env) {
    use rtk_broker::endpoint_state::{DeviceState, StartupEvidence, StartupQuery};
    use rtk_proto::{Signed, caps};
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &id).await;
    let (kept, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let unknown = rtk_types::SpaceId::from_bytes(random16());
    let not_in = create_space(&mut alice).await;
    let state = DeviceState {
        device: id.device,
        generation: 3,
        epochs: vec![(kept, 1), (unknown, 4), (not_in, 2)],
    };
    let query = StartupQuery {
        nonce: [33; 32],
        local: Signed::sign(state, &id.key).unwrap(),
    };
    let query = Frame {
        cap: caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.startup".into(),
        corr: 901,
        body: rtk_codec::to_vec(&Signed::sign(query, &id.key).unwrap()).unwrap(),
    };
    let reply = bob.call_frame(query).await;
    let evidence: Signed<StartupEvidence> = rtk_codec::from_slice(&reply.body).unwrap();
    let evidence = evidence.verify(&broker.key).unwrap();
    assert_eq!(evidence.generation, 0);
    let seen: Vec<_> = evidence.epochs.iter().map(|e| (e.space, e.epoch)).collect();
    // A space it is not in looks like one that does not exist.
    assert_eq!(seen, [(kept, 1), (unknown, 0), (not_in, 0)]);
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// PRD §4.6 step 1. Bob is off while Alice adds and removes somebody: the broker counts both commits
/// as waiting for him. Once he has acknowledged something from after them they explain nothing: a
/// copy of his state from before is that old. A space that removed him meanwhile is compared up
/// to his removal, and refuses none of the others.
async fn waiting_commits(env: Env) {
    use rtk_broker::endpoint_state::{DeviceState, StartupEvidence, StartupQuery};
    use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Receipts, Signed, caps};
    let broker = env.start(Start::default()).await;
    let bob_id = env.org.identity();
    let carol = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let (left, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let state = |id: &Identity, epoch| {
        let state = DeviceState {
            device: bob_id.device,
            generation: 1,
            epochs: vec![(space, epoch), (left, 1)],
        };
        Signed::sign(state, &id.key).unwrap()
    };
    let call = |op: &str, body| Frame {
        cap: caps::SIGNATURE_BINDING.parse().unwrap(),
        op: op.into(),
        corr: 900,
        body,
    };
    let register = call(
        "endpoint.register",
        rtk_codec::to_vec(&state(&bob_id, 1)).unwrap(),
    );
    let reply = bob.call_frame(register).await;
    rtk_codec::from_slice::<()>(&reply.body).unwrap();
    bob.close().await;

    add_members(&mut alice, space, 1, &[&carol]).await;
    send_text(&mut alice, space, 2, b"to all three").await;
    let removal = commit(&alice.id, space, 2, Generation(1), &[], &[carol.device]);
    open_or_refusal::<SendAccepted>(&alice.call(&removal).await).unwrap();
    let last = send_text(&mut alice, space, 3, b"to bob").await;
    let removal = commit(&alice.id, left, 1, Generation(1), &[], &[bob_id.device]);
    open_or_refusal::<SendAccepted>(&alice.call(&removal).await).unwrap();
    add_members(&mut alice, left, 2, &[&carol]).await;

    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let compare = async |bob: &mut Client, epoch| -> Vec<_> {
        let query = StartupQuery {
            nonce: [31; 32],
            local: state(&bob.id, epoch),
        };
        let query = rtk_codec::to_vec(&Signed::sign(query, &bob.id.key).unwrap()).unwrap();
        let reply = bob.call_frame(call("endpoint.startup", query)).await;
        let evidence: Signed<StartupEvidence> = rtk_codec::from_slice(&reply.body).unwrap();
        let evidence = evidence.verify(&broker.key).unwrap();
        let seen = evidence.epochs.iter();
        seen.map(|e| (e.space, e.epoch, e.queued_handshakes))
            .collect()
    };
    assert_eq!(compare(&mut bob, 1).await, [(space, 3, 2), (left, 2, 1)]);
    let receipt = Receipt::new(
        ReceiptKind::DeliveredToEndpoint,
        ReceiptSubject::Message(last.annotation.statement.message_ref()),
        Issuer::Device(bob_id.device),
        now(),
    );
    let receipts = Receipts {
        receipts: vec![Signed::sign(receipt.unwrap(), &bob_id.key).unwrap()],
    };
    open_or_refusal::<Accepted>(&bob.call(&receipts).await).unwrap();
    assert_eq!(compare(&mut bob, 1).await, [(space, 3, 0), (left, 2, 1)]);
    assert_eq!(compare(&mut bob, 3).await, [(space, 3, 0), (left, 2, 1)]);
    alice.close().await;
    bob.close().await;
    for other in other_callers(&env, &bob_id) {
        let mut caller = Client::connect(broker.addr, &env.ca, &other).await;
        assert_eq!(compare(&mut caller, 1).await, [(space, 0, 0), (left, 0, 0)]);
        caller.close().await;
    }
    broker.stop().await;
}

async fn native_startup(env: Env) {
    use rtk_broker::endpoint_state::{DeviceState, StartupEvidence, StartupQuery};
    use rtk_proto::{Signed, caps};
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut client).await;
    let register = |generation| Frame {
        cap: caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.register".into(),
        corr: generation + 100,
        body: rtk_codec::to_vec(
            &Signed::sign(
                DeviceState {
                    device: id.device,
                    generation,
                    epochs: vec![(space, 0)],
                },
                &id.key,
            )
            .unwrap(),
        )
        .unwrap(),
    };
    let query = || Frame {
        cap: caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.startup".into(),
        corr: 300,
        body: rtk_codec::to_vec(
            &Signed::sign(
                StartupQuery {
                    nonce: [27; 32],
                    local: Signed::sign(
                        DeviceState {
                            device: id.device,
                            generation: 0,
                            epochs: vec![(space, 0)],
                        },
                        &id.key,
                    )
                    .unwrap(),
                },
                &id.key,
            )
            .unwrap(),
        )
        .unwrap(),
    };
    let absent = client.call_frame(query()).await;
    assert_eq!(
        absent.open::<rtk_proto::Refused>().unwrap().outcome,
        Outcome::PolicyInputStale
    );
    let reply = client.call_frame(register(7)).await;
    rtk_codec::from_slice::<()>(&reply.body).unwrap();
    let reply = client.call_frame(register(2)).await;
    rtk_codec::from_slice::<()>(&reply.body).unwrap();
    let response = client.call_frame(query()).await;
    let evidence: Signed<StartupEvidence> = rtk_codec::from_slice(&response.body).unwrap();
    assert_eq!(
        evidence.verify(&broker.key).unwrap().generation,
        7,
        "registration alone must remain monotone, before any send can mask a downgrade"
    );
    let mut sent = message(&id, space, 0, &Spec::text(), b"monotonic startup evidence");
    sent.device_generation = 9;
    open_or_refusal::<SendAccepted>(&client.call(&sent).await).unwrap();
    let reply = client.call_frame(register(2)).await;
    rtk_codec::from_slice::<()>(&reply.body).unwrap();
    let response = client.call_frame(query()).await;
    let evidence: Signed<StartupEvidence> = rtk_codec::from_slice(&response.body).unwrap();
    let evidence = evidence.verify(&broker.key).unwrap();
    assert_eq!(evidence.generation, 9);
    assert_eq!(evidence.nonce, [27; 32]);
    assert_eq!(evidence.epochs.len(), 1);
    assert_eq!(evidence.epochs[0].space, space);
    assert_eq!(evidence.epochs[0].epoch, 0);
    client.close().await;
    broker.stop().await;
    let restarted = env.start(Start::default()).await;
    let mut client = Client::connect(restarted.addr, &env.ca, &id).await;
    let response = client.call_frame(query()).await;
    let evidence: Signed<StartupEvidence> = rtk_codec::from_slice(&response.body).unwrap();
    assert_eq!(evidence.verify(&restarted.key).unwrap().generation, 9);
    client.close().await;
    restarted.stop().await;
}
