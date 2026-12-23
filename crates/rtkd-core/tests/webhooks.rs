#![cfg(all(unix, feature = "notify"))]
//! Ping, egress and ingest webhooks through members' running daemons and a real broker (PRD §17.3,
//! §25 C1 and E4): registration and its approval, the origin challenge, signed delivery to a sink
//! that also fails, limits and loses its answers, key rotation, redrive, removal, and events a
//! provider signs, repeats and forges. Signatures are checked here with a plain Ed25519
//! verification over the bytes a sink receives, not with the code that made them.
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[path = "support/member_daemon.rs"]
mod member_daemon;
#[path = "../../rtk-bridges/tests/support/platform.rs"]
mod platform;
#[path = "support/platform_custody.rs"]
mod platform_custody;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[path = "../../rtk-bridges/tests/support/world.rs"]
mod world;

use member_daemon::Daemon;
use platform_custody::{Custody, Use};
use rtk_api::{
    dto::{
        ConfirmRequest, DerivativeConsentRequest, ExternalEffectScope, IngestPlacement,
        IngestProfile, MessageRequest, PageRequest, ProposalRequest, Rce, ReconcileRequest,
        RegistrationRequest, Reply, WebhookKind, WebhookPublicKey, WebhookRedriveRequest,
        WebhookRegisterRequest, WebhookRotateRequest, WebhookSigning, WebhookStance, WebhookState,
        WebhookUndeliveredState, WebhookView,
    },
    ops,
};
use rtk_bridges::{Platform, outbound::operation_descriptors};
use rtk_crypto::KeyStore as _;
use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision, DerivativeValue, Signed};
use rtk_testkit::{
    Delivery, Reply as Answer, WebhookSink,
    provider::{Provider, ProviderFake, known},
};
use rtk_types::{DurationMs, MessageRef, Outcome, RegistrationId, SpaceId};
use rtkd_core::webhooks::WebhookWorker;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use world::{Base, OffsetClock, SERIAL};

const PATIENCE: Duration = Duration::from_secs(120);
/// Longer than any worker's round: what has not happened by then is not going to.
const ROUND: Duration = Duration::from_secs(12);

async fn awaited<F, Fut>(what: &str, mut condition: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while !condition().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
#[track_caller]
fn completed<T: std::fmt::Debug>(reply: Reply<T>) -> T {
    match reply {
        Reply::Completed { result } => result,
        reply => panic!("expected completed, got {reply:?}"),
    }
}
#[track_caller]
fn outcome<T: std::fmt::Debug>(reply: Reply<T>) -> Outcome {
    match reply {
        Reply::Reported { outcome, .. } => outcome,
        reply => panic!("expected a typed outcome, got {reply:?}"),
    }
}

/// The road to the sink, which can be cut before anything reaches it or after the sink has acted.
struct Road {
    state: Arc<AtomicU8>,
    task: tokio::task::JoinHandle<()>,
}
const OPEN: u8 = 0;
const CLOSED: u8 = 1;
const SWALLOWS_ANSWERS: u8 = 2;
impl Road {
    async fn to(sink: &WebhookSink, port: u16) -> Self {
        let state = Arc::new(AtomicU8::new(OPEN));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        let target = sdk::port_of(&sink.url());
        let current = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut near, _)) = listener.accept().await else {
                    continue;
                };
                let state = current.clone();
                tokio::spawn(async move {
                    if state.load(Ordering::SeqCst) == CLOSED {
                        return;
                    }
                    let mut far = tokio::net::TcpStream::connect(("127.0.0.1", target))
                        .await
                        .unwrap();
                    if state.load(Ordering::SeqCst) == OPEN {
                        let _ = tokio::io::copy_bidirectional(&mut near, &mut far).await;
                        return;
                    }
                    // Let the handshake and the request through; once the request is with the sink,
                    // its answer goes nowhere.
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let (mut up, mut down) = (vec![0; 65536], vec![0; 65536]);
                    let mut sent = 0;
                    loop {
                        tokio::select! {
                            read = near.read(&mut up) => match read {
                                Ok(0) | Err(_) => return,
                                Ok(read) => {
                                    sent += 1;
                                    far.write_all(&up[..read]).await.unwrap();
                                }
                            },
                            read = far.read(&mut down) => match read {
                                Ok(0) | Err(_) => return,
                                // The first flight from the client is its hello, the rest carries
                                // its finish and then the request.
                                Ok(read) if sent < 3 => near.write_all(&down[..read]).await.unwrap(),
                                Ok(_) => return,
                            },
                        }
                    }
                });
            }
        });
        Self { state, task }
    }
    fn is(&self, state: u8) {
        self.state.store(state, Ordering::SeqCst);
    }
}
impl Drop for Road {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The members' daemons and the sink, reached where the broker and the operator allow it.
struct Running {
    base: Box<Base>,
    clock: OffsetClock,
    sink: WebhookSink,
    road: Road,
    url: String,
    alice: Daemon,
    worker: WebhookWorker,
    bob: Daemon,
    custody: Custody,
    _state: tempfile::TempDir,
}
impl Running {
    async fn start(webhooks: &str, custody: Option<Custody>) -> Self {
        let clock = OffsetClock::default();
        let base = Base::build_for(Arc::new(clock.clone()), Platform::Slack).await;
        let sink = WebhookSink::start(&base.world.ca).await;
        let road = Road::to(&sink, base.world.hook_port).await;
        let state = rtk_testkit::private_tempdir().unwrap();
        let origin = format!("https://127.0.0.1:{}", base.world.hook_port);
        let ca = state.path().join("sinks.der");
        std::fs::write(&ca, base.world.ca.cert_der()).unwrap();
        std::fs::write(
            state.path().join("daemon.toml"),
            format!(
                "[webhooks]\nca = [\"{}\"]\ninternal = [{{ origin = \"{origin}\", addresses = [\"127.0.0.1\"] }}]\n{webhooks}",
                ca.display()
            ),
        )
        .unwrap();
        // The endpoint knows its broker by the provisioning a remote one leaves.
        std::fs::write(
            state.path().join("remote-broker.rce"),
            rtk_codec::to_vec(&rtkd_core::endpoint::RemoteBrokerProvision {
                endpoint: format!("wss://127.0.0.1:{}/v1/ws", base.world.port),
                ca: base.world.ca.cert_der().to_vec(),
                broker: base.alice.endpoint.secret_sequencer_key(),
                anchor: rtk_sdk::local_broker::TrustAnchor {
                    org: base.world.pki.org,
                    root: base.world.pki.root.verifying_key(),
                    authorities: vec![base.world.pki.authority_cert.clone()],
                    namespace: None,
                    probationary: false,
                },
                addresses: vec!["127.0.0.1".parse().unwrap()],
            })
            .unwrap(),
        )
        .unwrap();
        let machine = rtk_crypto::MachineId::detect().unwrap();
        let machine_key =
            rtk_crypto::MachineKey::load_or_create(&state.path().join("machine.key")).unwrap();
        let keys = Arc::new(
            rtk_crypto::FileKeyStore::create(
                &state.path().join("keys.rce"),
                rtk_crypto::Unlock::MachineKey(&machine_key),
                Default::default(),
                &machine,
            )
            .unwrap(),
        );
        let custody = match custody {
            Some(custody) => custody,
            None => Custody::start(&base.world.ca, &[]).await,
        };
        let alice = Daemon::start_in(
            &base,
            &base.alice,
            base.a.clone(),
            state.path().to_owned(),
            true,
            Some(keys),
        )
        .await;
        // As `rtkd run` does before it serves anything: her note-to-self space, where what her
        // endpoint does outside is journaled, is known to the broker.
        let runtime = alice.context.endpoint().unwrap();
        let (solo, _) = runtime.ensure_solo().await.unwrap();
        runtime.publish_space(solo).await.unwrap();
        let worker = WebhookWorker::start(alice.context.clone(), custody.gate());
        let bob = Daemon::start_for(&base, &base.bob, base.b.clone()).await;
        let running = Self {
            url: format!("{origin}/hook"),
            base,
            clock,
            sink,
            road,
            alice,
            worker,
            bob,
            custody,
            _state: state,
        };
        // Bob's own decision about where his words may be sent on.
        running.bob_allows().await;
        running
    }
    /// Bob publishes that his words may leave as derivatives; his message still says which.
    async fn bob_allows(&self) {
        let published = self
            .bob
            .call::<ops::DerivativeConsentPublish>(&DerivativeConsentRequest {
                space: self.base.space,
                value: DerivativeValue::Allow,
            })
            .await
            .reply;
        assert!(
            matches!(
                published,
                Reply::Completed { .. }
                    | Reply::Reported {
                        outcome: Outcome::DurablyQueued,
                        ..
                    }
            ),
            "{published:?}"
        );
    }
    async fn grant(&self, rights: &[&str]) {
        self.base
            .grant(&self.base.alice, |held| {
                for right in rights {
                    held.insert(rtk_policy::Right::new(*right).unwrap());
                }
            })
            .await;
    }
    fn request(&self, kind: WebhookKind) -> WebhookRegisterRequest {
        WebhookRegisterRequest {
            space: self.base.space,
            kind,
            sink_url: Some(self.url.clone()),
            device: None,
            selector: None,
            expiry: None,
            scope: ExternalEffectScope::Notify,
            stance: WebhookStance::DuplicateTolerant,
            signing: WebhookSigning::Ed25519,
            ingest: None,
            approval: None,
            age_recipient: None,
        }
    }
    /// What Alice is shown. A session that a jump in time ended is opened again meanwhile.
    async fn view(&self, registration: RegistrationId) -> WebhookView {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            match self
                .alice
                .call::<ops::WebhookGet>(&RegistrationRequest { registration })
                .await
                .reply
            {
                Reply::Completed { result } => return result,
                reply => assert!(tokio::time::Instant::now() < deadline, "{reply:?}"),
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    /// The sink's administrator serves the token Alice was shown, and she has it checked.
    async fn prove(&self, view: &WebhookView) -> WebhookView {
        let challenge = view.challenge.clone().expect("a challenge to serve");
        let path = challenge
            .url
            .strip_prefix(self.url.strip_suffix("/hook").unwrap())
            .expect("the challenge is at the sink's own origin")
            .to_owned();
        assert_eq!(
            path,
            format!("/.well-known/ratatoskr-sink/{}", view.registration)
        );
        self.sink.install_challenge(path, challenge.token);
        completed(
            self.alice
                .call::<ops::WebhookVerify>(&RegistrationRequest {
                    registration: view.registration,
                })
                .await
                .reply,
        )
    }
    /// Bob says something, with what he allows of it.
    async fn says(&self, text: &str, change: impl FnOnce(&mut rtk_sdk::Compose)) -> MessageRef {
        let bob = &self.base.bob.endpoint;
        world::acknowledge_pending(&self.base.bob, self.base.space).await;
        let mut compose = rtk_sdk::Compose::new(
            self.base.space,
            bob.space_info(self.base.space).await.unwrap().main_thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.derivative_policy.webhook = DerivativeValue::Allow;
        change(&mut compose);
        let sent = bob.send(compose).await.unwrap();
        let deadline = tokio::time::Instant::now() + PATIENCE;
        while self
            .base
            .b
            .wait_accepted(sent, Duration::from_secs(10))
            .await
            .is_err()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "Bob's message was never accepted"
            );
            // The space's declared recipients grew: he confirms what his endpoint shows him.
            if let Ok(proposal) = bob.propose_egress_acknowledgment(self.base.space).await {
                confirm(&self.bob, &self.base.bob, proposal).await;
            }
        }
        bob.sent_ref(sent).await.unwrap()
    }
    async fn undelivered(
        &self,
        registration: RegistrationId,
        message: MessageRef,
    ) -> Option<rtk_api::dto::WebhookUndelivered> {
        self.view(registration)
            .await
            .undelivered
            .into_iter()
            .find(|row| row.message == Some(message))
    }
    async fn close(self) {
        self.worker.shutdown().await;
        self.alice.close().await;
        self.bob.close().await;
        self.custody.close().await;
    }
}

/// `member` confirms `proposal` on a separated device, through their daemon.
async fn confirm(daemon: &Daemon, member: &sdk::Member, proposal: rtk_types::ProposalId) {
    let held = completed(
        daemon
            .call::<ops::ProposalGet>(&ProposalRequest { proposal })
            .await
            .reply,
    )
    .proposal
    .decode()
    .unwrap();
    let rendered = member.endpoint.render_proposal(&held).unwrap();
    let key = member
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal,
            class: held.class,
            decision: CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: CeremonyChannel::SeparateDevice,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    completed(
        daemon
            .call::<ops::Confirm>(&ConfirmRequest {
                secret_grants: Vec::new(),
                proposal,
                confirmation: Some(Rce::new(&confirmation).unwrap()),
            })
            .await
            .reply,
    );
}

fn burning(trigger: rtk_types::BurnTrigger) -> rtk_proto::HeaderBurnClass {
    rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([trigger]),
        hide_until_floor: false,
    }
}
fn header<'a>(delivery: &'a Delivery, name: &str) -> &'a str {
    delivery.headers[name].to_str().unwrap()
}
/// Verify a delivery as a sink that pins `keys` would: Ed25519 over `id.timestamp.body`. Returns
/// how many of the pinned keys signed it.
fn signed_by(delivery: &Delivery, keys: &[WebhookPublicKey]) -> usize {
    use ed25519_dalek::Verifier;
    let content = [
        header(delivery, "webhook-id").as_bytes(),
        b".",
        header(delivery, "webhook-timestamp").as_bytes(),
        b".",
        &delivery.body,
    ]
    .concat();
    let signatures: Vec<ed25519_dalek::Signature> = header(delivery, "webhook-signature")
        .split(' ')
        .map(|entry| {
            let tag = entry.strip_prefix("v1a,").expect("the asymmetric scheme");
            ed25519_dalek::Signature::from_slice(
                &data_encoding::BASE64.decode(tag.as_bytes()).unwrap(),
            )
            .unwrap()
        })
        .collect();
    keys.iter()
        .filter(|WebhookPublicKey::Ed25519 { hex }| {
            let key = ed25519_dalek::VerifyingKey::from_bytes(hex).unwrap();
            signatures
                .iter()
                .any(|signature| key.verify(&content, signature).is_ok())
        })
        .count()
}
fn json(delivery: &Delivery) -> serde_json::Value {
    serde_json::from_slice(&delivery.body).unwrap()
}
fn page(space: SpaceId) -> PageRequest {
    PageRequest {
        space: Some(space),
        cursor: None,
        limit: 50,
    }
}

#[test]
fn a_ping_tells_a_proven_sink_that_something_happened_and_nothing_more() {
    world::on_large_stack(ping);
}
async fn ping() {
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    let request = r.request(WebhookKind::Ping);
    assert_eq!(
        outcome(r.alice.call::<ops::WebhookRegister>(&request).await.reply),
        Outcome::PolicyDenied,
        "registering needs its own right"
    );
    r.grant(&["webhook:register:ping"]).await;
    let view = completed(r.alice.call::<ops::WebhookRegister>(&request).await.reply);
    assert_eq!(view.state, WebhookState::PendingChallenge);
    assert_eq!(view.signing_keys.len(), 1);
    // Every member sees that it exists, and only its registrant where it goes.
    awaited("Bob to see the declaration", || async {
        completed(
            r.bob
                .call::<ops::WebhookList>(&page(r.base.space))
                .await
                .reply,
        )
        .items
        .iter()
        .any(|seen| seen.registration == view.registration && seen.sink_url.is_none())
    })
    .await;
    r.says("before the proof", |_| {}).await;
    tokio::time::sleep(ROUND).await;
    assert!(
        r.sink.deliveries().is_empty(),
        "an unproven origin is sent nothing"
    );
    let view = r.prove(&view).await;
    assert_eq!(view.state, WebhookState::Verified);

    // The first attempt fails; the retry is the same event under a fresh timestamp.
    r.sink.queue_reply(Answer::Fail(500));
    r.says("the launch code is swordfish", |_| {}).await;
    let seen = r.sink.wait_for(2, PATIENCE).await;
    assert_eq!(
        header(&seen[0], "webhook-id"),
        header(&seen[1], "webhook-id")
    );
    assert_eq!(seen[0].body, seen[1].body);
    for delivery in &seen {
        assert_eq!(signed_by(delivery, &view.signing_keys), 1);
        let body = json(delivery);
        assert_eq!(body["type"], "ratatoskr.activity");
        let mut fields: Vec<_> = body["data"].as_object().unwrap().keys().cloned().collect();
        fields.sort();
        assert_eq!(fields, ["cursor", "space", "subscription"]);
        let text = String::from_utf8_lossy(&delivery.body).into_owned();
        assert!(!text.contains("swordfish") && !text.contains(&r.base.space.to_string()));
        assert!(delivery.body.len() <= 4096);
    }
    // Something that will burn leaves no cursor.
    let before = r.sink.deliveries().len();
    r.says("this one burns", |compose| {
        compose.burn = Some(burning(rtk_types::BurnTrigger::AfterDuration {
            after: DurationMs::from_hours(1),
        }));
    })
    .await;
    let seen = r.sink.wait_for(before + 1, PATIENCE).await;
    let data = json(seen.last().unwrap())["data"].clone();
    assert!(data.get("cursor").is_none() && data.get("kind").is_none());

    // Rotation: both keys sign until the replaced one retires, and the origin is proven again.
    let rotated = completed(
        r.alice
            .call::<ops::WebhookRotate>(&WebhookRotateRequest {
                registration: view.registration,
                signing_handle: None,
                key: None,
            })
            .await
            .reply,
    );
    assert_eq!(rotated.signing_keys.len(), 2);
    assert_eq!(rotated.signing_keys[1], view.signing_keys[0]);
    let before = r.sink.deliveries().len();
    r.says("after the rotation", |_| {}).await;
    let seen = r.sink.wait_for(before + 1, PATIENCE).await;
    assert_eq!(signed_by(seen.last().unwrap(), &rotated.signing_keys), 2);
    let proven = r.prove(&rotated).await;
    assert_eq!(proven.state, WebhookState::Verified);

    completed(
        r.alice
            .call::<ops::WebhookRemove>(&RegistrationRequest {
                registration: view.registration,
            })
            .await
            .reply,
    );
    let before = r.sink.deliveries().len();
    r.says("after the removal", |_| {}).await;
    tokio::time::sleep(ROUND).await;
    assert_eq!(r.sink.deliveries().len(), before);
    r.close().await;
}

/// Alice asks for an egress webhook; her own confirmation is not the space's approval, and Bob's
/// daemon turns the request she sent into his decision.
async fn approved(r: &Running, request: &WebhookRegisterRequest) -> WebhookView {
    let proposal = match r.alice.call::<ops::WebhookRegister>(request).await.reply {
        Reply::Reported {
            outcome: Outcome::CeremonyRequired,
            proposal_id: Some(proposal),
            ..
        } => proposal,
        reply => panic!("an egress webhook is the space's decision: {reply:?}"),
    };
    let with = WebhookRegisterRequest {
        approval: Some(proposal),
        ..request.clone()
    };
    let refused = |reply| {
        assert!(matches!(
            outcome(reply),
            Outcome::CeremonyRequired | Outcome::PolicyDenied
        ));
    };
    refused(r.alice.call::<ops::WebhookRegister>(&with).await.reply);
    confirm(&r.alice, &r.base.alice, proposal).await;
    refused(r.alice.call::<ops::WebhookRegister>(&with).await.reply);
    let ask = world::until(&r.base.bob.endpoint, || async {
        r.base
            .bob
            .endpoint
            .history(r.base.space)
            .await
            .unwrap()
            .into_iter()
            .rfind(|row| row.kind == rtk_types::Kind::ApprovalRequest)
            .map(|row| row.message)
    })
    .await;
    let shown = completed(
        r.bob
            .call::<ops::ApprovalPropose>(&MessageRequest { message: ask })
            .await
            .reply,
    )
    .proposal
    .decode()
    .unwrap();
    let text = r.base.bob.endpoint.render_proposal(&shown).unwrap().text;
    for expected in [
        r.url.as_str(),
        "Approves future deliveries matching",
        "this sink keeps what it receives",
    ] {
        assert!(text.contains(expected), "{expected:?} in {text}");
    }
    world::acknowledge_pending(&r.base.bob, r.base.space).await;
    confirm(&r.bob, &r.base.bob, shown.id).await;
    world::until(&r.base.alice.endpoint, || async {
        match r.alice.call::<ops::WebhookRegister>(&with).await.reply {
            Reply::Completed { result } => Some(result),
            _ => None,
        }
    })
    .await
}

#[test]
fn an_approved_egress_webhook_sends_consented_plaintext_once_and_says_what_it_did_not_send() {
    world::on_large_stack(egress);
}
async fn egress() {
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    r.grant(&["webhook:register:egress", "burn"]).await;
    let request = WebhookRegisterRequest {
        stance: WebhookStance::E3AtMostOnce,
        ..r.request(WebhookKind::Egress)
    };
    // What cannot be had is refused before anyone is asked.
    for (refused, expected) in [
        (
            WebhookRegisterRequest {
                sink_url: Some("https://169.254.169.254/hook".into()),
                ..request.clone()
            },
            Outcome::PolicyDenied,
        ),
        (
            WebhookRegisterRequest {
                scope: ExternalEffectScope::Billing,
                ..request.clone()
            },
            Outcome::PolicyDenied,
        ),
        (
            WebhookRegisterRequest {
                signing: WebhookSigning::CompatHmac,
                ..request.clone()
            },
            Outcome::CapabilityAbsent,
        ),
    ] {
        assert_eq!(
            outcome(r.alice.call::<ops::WebhookRegister>(&refused).await.reply),
            expected
        );
    }
    r.says("said before there was a webhook", |_| {}).await;
    let view = approved(&r, &request).await;
    let id = view.registration;
    let view = r.prove(&view).await;
    assert_eq!(view.state, WebhookState::Verified);

    // Carol has published no decision, so what she says waits, and holds up nobody else.
    let undecided = {
        let carol = &r.base.carol.endpoint;
        world::acknowledge_pending(&r.base.carol, r.base.space).await;
        let mut compose = rtk_sdk::Compose::new(
            r.base.space,
            carol.space_info(r.base.space).await.unwrap().main_thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: "nobody asked me".into(),
                supersedes: None,
            }),
        );
        compose.derivative_policy.webhook = DerivativeValue::Allow;
        let sent = carol.send(compose).await.unwrap();
        r.base
            .c
            .wait_accepted(sent, Duration::from_secs(30))
            .await
            .unwrap();
        carol.sent_ref(sent).await.unwrap()
    };
    // A consented message arrives, as signed plaintext with its provenance.
    let sent = r.says("the build is green", |_| {}).await;
    let seen = r.sink.wait_for(1, PATIENCE).await;
    assert_eq!(signed_by(&seen[0], &view.signing_keys), 1);
    let body = json(&seen[0]).to_string();
    assert!(body.contains("the build is green") && body.contains("untrusted"));
    assert!(body.contains(&r.base.bob.principal.to_string()));
    assert!(!body.contains("said before there was a webhook"));
    // The disclosure was in Alice's ledger before it left.
    let (solo, _) = r
        .alice
        .context
        .endpoint()
        .unwrap()
        .ensure_solo()
        .await
        .unwrap();
    assert!(
        !r.base
            .alice
            .endpoint
            .disclosures(solo, None, 16)
            .await
            .unwrap()
            .is_empty()
    );

    let waiting = r.undelivered(id, undecided).await.unwrap();
    assert_eq!(waiting.state, WebhookUndeliveredState::Retrying);
    assert_eq!(waiting.reason, Some(Outcome::PolicyStaleSyncRequired));

    // Withheld by its author, and view-once: neither is sent, and each is reported.
    let withheld = r
        .says("keep this here", |compose| {
            compose.derivative_policy.webhook = DerivativeValue::WithinSpace;
        })
        .await;
    let once = r
        .says("look once", |compose| {
            compose.burn = Some(burning(rtk_types::BurnTrigger::ViewOnce));
        })
        .await;
    for message in [withheld, once] {
        awaited("a withheld message to be reported", || async {
            r.undelivered(id, message)
                .await
                .is_some_and(|row| row.state == WebhookUndeliveredState::Skipped)
        })
        .await;
    }
    // A sink that says no is not asked again.
    r.sink.queue_reply(Answer::Fail(404));
    let refused = r.says("no such hook", |_| {}).await;
    awaited("the refusal to be recorded", || async {
        r.undelivered(id, refused)
            .await
            .is_some_and(|row| row.state == WebhookUndeliveredState::Rejected)
    })
    .await;
    assert_eq!(r.sink.deliveries().len(), 2);

    // The sink acts and its answer is lost: at most once means it is not sent again, until someone
    // who knows says it did not happen. Then it is the same event.
    r.road.is(SWALLOWS_ANSWERS);
    let lost = r.says("restart the worker", |_| {}).await;
    awaited("the outcome to be unknown", || async {
        r.undelivered(id, lost)
            .await
            .is_some_and(|row| row.state == WebhookUndeliveredState::OutcomeUnknown)
    })
    .await;
    r.road.is(OPEN);
    tokio::time::sleep(ROUND).await;
    let seen = r.sink.wait_for(3, PATIENCE).await;
    assert_eq!(
        seen.len(),
        3,
        "an unknown outcome is never retried by itself"
    );
    let unknown = r.undelivered(id, lost).await.unwrap();
    assert_eq!(
        outcome(
            r.alice
                .call::<ops::Reconcile>(&ReconcileRequest {
                    request: unknown.request.expect("the request a reconciler names"),
                    attempt: None,
                    resolution: rtk_proto::Resolution::ConfirmedNotDone,
                    note: "the worker did not restart".into(),
                })
                .await
                .reply
        ),
        Outcome::DurablyQueued
    );
    let seen = r.sink.wait_for(4, PATIENCE).await;
    assert_eq!(
        header(&seen[2], "webhook-id"),
        header(&seen[3], "webhook-id")
    );
    assert_eq!(seen[2].body, seen[3].body);
    awaited("the delivery to be done", || async {
        r.undelivered(id, lost).await.is_none()
    })
    .await;

    // Nothing reaches the sink for a day: the event is a dead letter, and only a person sends it
    // on, once, as the event it always was.
    r.road.is(CLOSED);
    let dead = r.says("the late one", |_| {}).await;
    let burned = r.says("the one that burns", |_| {}).await;
    awaited("both to be waiting", || async {
        r.undelivered(id, burned).await.is_some_and(|row| {
            row.state == WebhookUndeliveredState::Retrying && row.reason.is_some()
        })
    })
    .await;
    r.base.pass_time(&r.clock, DurationMs::from_hours(25)).await;
    for message in [dead, burned] {
        awaited("the dead letter", || async {
            r.undelivered(id, message)
                .await
                .is_some_and(|row| row.state == WebhookUndeliveredState::DeadLettered)
        })
        .await;
    }
    r.road.is(OPEN);
    tokio::time::sleep(ROUND).await;
    assert_eq!(r.sink.deliveries().len(), 4, "a redrive is never automatic");
    let burn = r.base.alice.endpoint.request_burn(burned).await.unwrap();
    r.base.a.burn(burn).await.unwrap();
    // A day old, Bob's published decision is stale: his endpoint states it again.
    r.bob_allows().await;
    let redrive = |message| WebhookRedriveRequest {
        registration: id,
        message,
    };
    awaited("the redrive to pass every gate again", || async {
        matches!(
            r.alice
                .call::<ops::WebhookRedrive>(&redrive(dead))
                .await
                .reply,
            Reply::Completed { .. }
        )
    })
    .await;
    let seen = r.sink.wait_for(5, PATIENCE).await;
    assert!(json(&seen[4]).to_string().contains("the late one"));
    assert!(matches!(
        outcome(
            r.alice
                .call::<ops::WebhookRedrive>(&redrive(burned))
                .await
                .reply
        ),
        Outcome::TargetBurned | Outcome::BurnedBeforeDelivery | Outcome::PolicyDenied
    ));
    assert_eq!(
        outcome(
            r.alice
                .call::<ops::WebhookRedrive>(&redrive(sent))
                .await
                .reply
        ),
        Outcome::NotFound
    );

    // The broker carried all of it and holds the sink's address nowhere.
    let needle = r.url.as_bytes();
    let mut stack = vec![r.base.world.dir.path().to_owned()];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                stack.push(entry.path());
            } else if let Ok(bytes) = std::fs::read(entry.path()) {
                assert!(
                    !bytes.windows(needle.len()).any(|window| window == needle),
                    "{}",
                    entry.path().display()
                );
            }
        }
    }
    completed(
        r.alice
            .call::<ops::WebhookRemove>(&RegistrationRequest { registration: id })
            .await
            .reply,
    );
    r.says("after the removal", |_| {}).await;
    tokio::time::sleep(ROUND).await;
    assert_eq!(r.sink.deliveries().len(), 5);
    r.close().await;
}

#[test]
fn a_provider_posts_signed_events_into_the_space_through_the_members_own_listener() {
    world::on_large_stack(ingest);
}
async fn ingest() {
    let _serial = SERIAL.lock().await;
    // A certificate for the member's own name, from the CA the providers trust.
    let ca = rtk_testkit::TestCa::new();
    let files = rtk_testkit::private_tempdir().unwrap();
    let certificate = ca.issue_localhost();
    let (chain, key) = (files.path().join("tls.pem"), files.path().join("tls.key"));
    std::fs::write(&chain, certificate.cert_pem()).unwrap();
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&key)
            .unwrap()
            .write_all(certificate.key_pem().as_bytes())
            .unwrap();
    }
    let port = rtk_testkit::free_port();
    let telnyx = ProviderFake::start(&ca, Provider::Telnyx).await;
    let github = ProviderFake::start(&ca, Provider::GitHub).await;
    let custody = Custody::start(&ca, &[github.url()]).await;
    let r = Running::start(
        &format!(
            "[webhooks.ingest]\norigin = \"https://localhost:{port}\"\n[webhooks.ingest.listener]\nlisten = \"127.0.0.1:{port}\"\ncertificate = \"{}\"\nkey = \"{}\"\n",
            chain.display(),
            key.display()
        ),
        Some(custody),
    )
    .await;
    r.grant(&["webhook:register:ingest", "secret:use"]).await;
    let pinned: [u8; 32] = data_encoding::BASE64
        .decode(telnyx.public_key().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let profile = |name: &str| IngestProfile {
        profile: name.parse().unwrap(),
        placement: IngestPlacement::I1,
        verification_handle: None,
        key: Some(WebhookPublicKey::Ed25519 { hex: pinned }),
        domain: "localhost".into(),
    };
    let request = |ingest| WebhookRegisterRequest {
        sink_url: None,
        stance: WebhookStance::E3AtMostOnce,
        ingest: Some(ingest),
        ..r.request(WebhookKind::Ingest)
    };
    let telnyx_profile = "rtk.cap.webhook.ingest.telnyx/1";
    for (refused, expected) in [
        (
            IngestProfile {
                placement: IngestPlacement::I2,
                ..profile(telnyx_profile)
            },
            Outcome::CapabilityAbsent,
        ),
        (
            profile("rtk.cap.webhook.ingest.unheard-of/1"),
            Outcome::CapabilityAbsent,
        ),
        (
            IngestProfile {
                domain: "elsewhere.example".into(),
                ..profile(telnyx_profile)
            },
            Outcome::PolicyDenied,
        ),
    ] {
        assert_eq!(
            outcome(
                r.alice
                    .call::<ops::WebhookRegister>(&request(refused))
                    .await
                    .reply
            ),
            expected
        );
    }
    let view = completed(
        r.alice
            .call::<ops::WebhookRegister>(&request(profile(telnyx_profile)))
            .await
            .reply,
    );
    let url = view.callback_url.clone().unwrap();
    assert!(
        view.declaration
            .as_ref()
            .unwrap()
            .contains("retry horizon unknown")
    );
    let now =
        || i64::try_from(rtk_env::Clock::now(&rtk_env::SystemClock).as_millis() / 1000).unwrap();
    let event =
        |id: &str, text: &str, at| telnyx.text_message(&url, id, "+15550100099", text, &[], at);
    let first = event("EVT1", "the pump stopped", now());
    awaited("the listener", || async {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    })
    .await;
    assert_eq!(first.deliver(&ca, &url).await, 200);
    assert_eq!(
        first.deliver(&ca, &url).await,
        200,
        "a repeat is acknowledged"
    );
    let mut forged = first.clone();
    forged.body = String::from_utf8(forged.body)
        .unwrap()
        .replace("stopped", "exploded")
        .into_bytes();
    assert_eq!(forged.deliver(&ca, &url).await, 401);
    assert_eq!(
        event("EVT2", "from last week", now() - 3600)
            .deliver(&ca, &url)
            .await,
        401
    );
    assert_eq!(
        event("EVT3", "started again", now())
            .deliver(&ca, &url)
            .await,
        200
    );
    let external = || async {
        let mut bodies = Vec::new();
        for row in r.base.bob.endpoint.history(r.base.space).await.unwrap() {
            if row.kind == rtk_types::Kind::External
                && let Ok(view) = r.base.bob.endpoint.bridge_message(row.message).await
                && let rtk_proto::Payload::External(external) = view.payload
            {
                bodies.push(String::from_utf8_lossy(&external.content).into_owned());
            }
        }
        bodies
    };
    awaited("Bob to hold both events", || async {
        external().await.len() >= 2
    })
    .await;
    let held = external().await;
    assert_eq!(held.len(), 2);
    assert!(held[0].contains("the pump stopped") && held[1].contains("started again"));
    // Each says how it was verified and who could have made it up.
    assert!(held.iter().all(|body| body.contains("member-verified")
        && body.contains("SourceKeyHolder")
        && body.contains("untrusted")));

    // The provider changes its key. Both are accepted while old events may still be retried.
    let replaced = ProviderFake::start(&ca, Provider::Telnyx).await;
    let next: [u8; 32] = data_encoding::BASE64
        .decode(replaced.public_key().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let under_new_key = replaced.text_message(&url, "EVT4", "+15550100099", "new key", &[], now());
    assert_eq!(under_new_key.deliver(&ca, &url).await, 401);
    let rotated = completed(
        r.alice
            .call::<ops::WebhookRotate>(&WebhookRotateRequest {
                registration: view.registration,
                signing_handle: None,
                key: Some(WebhookPublicKey::Ed25519 { hex: next }),
            })
            .await
            .reply,
    );
    assert_eq!(rotated.signing_keys.len(), 2);
    assert_eq!(under_new_key.deliver(&ca, &url).await, 200);
    assert_eq!(
        event("EVT5", "old key", now()).deliver(&ca, &url).await,
        200
    );

    // GitHub shares a secret, which only the custodian holds.
    let secret = r
        .custody
        .credential(
            &r.alice.context.state_dir,
            &r.base.alice,
            r.base.space,
            &github.webhook_secret(),
            &[Use {
                operation: "verify",
                platform: "github",
                account: known::REPOSITORY.into(),
                gateway: "webhook".into(),
                gateway_pin: [0; 32],
                origin: github.url(),
                pin: github.spki(),
            }],
        )
        .await;
    let view = completed(
        r.alice
            .call::<ops::WebhookRegister>(&request(IngestProfile {
                verification_handle: Some(secret),
                key: None,
                ..profile("rtk.cap.webhook.ingest.github/1")
            }))
            .await
            .reply,
    );
    let github_url = view.callback_url.clone().unwrap();
    let comment = github.comment("created", known::ISSUE, 9, 42, "please look");
    assert_eq!(comment.deliver(&ca, &github_url).await, 200);
    let mut forged = comment.clone();
    forged.body.push(b' ');
    assert_eq!(forged.deliver(&ca, &github_url).await, 401);
    awaited("the comment", || async {
        external()
            .await
            .iter()
            .any(|body| body.contains("please look") && body.contains("SourceAndMember"))
    })
    .await;

    completed(
        r.alice
            .call::<ops::WebhookRemove>(&RegistrationRequest {
                registration: view.registration,
            })
            .await
            .reply,
    );
    assert_eq!(
        github
            .comment("created", known::ISSUE, 10, 42, "too late")
            .deliver(&ca, &github_url)
            .await,
        404
    );
    r.close().await;
}
