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
#[path = "../../rtk-sdk/tests/common/sqlite_rows.rs"]
mod sqlite_rows;
#[path = "../../rtk-bridges/tests/support/world.rs"]
mod world;

use member_daemon::Daemon;
use platform_custody::{Custody, Use};
use rtk_api::{
    dto::{
        ConfirmRequest, DerivativeConsentRequest, ExternalEffectScope, IngestPlacement,
        IngestProfile, MessageRequest, PageRequest, PingField, ProposalRequest, Rce,
        ReconcileRequest, RegistrationRequest, Reply, WebhookKind, WebhookPublicKey,
        WebhookRedriveRequest, WebhookRegisterRequest, WebhookRotateRequest, WebhookSenderProfile,
        WebhookSigning, WebhookStance, WebhookState, WebhookUndeliveredState, WebhookView,
    },
    ops,
};
use rtk_bridges::Platform;
use rtk_crypto::KeyStore as _;
use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision, DerivativeValue, Signed};
use rtk_secrets::policy::{Destination, ParameterRule, UseClause, UseForm};
use rtk_testkit::{
    Delivery, Reply as Answer, WebhookSink,
    provider::{Callback, Provider, ProviderFake, known},
};
use rtk_types::{
    DurationMs, EffectClass, MessageRef, MraClass, Outcome, RegistrationId, SpaceId, UseClass,
};
use rtkd_core::webhooks::WebhookWorker;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use world::{Base, OffsetClock, SERIAL};

/// What the enrolled endpoints may run: the daemon's own table for a delivery, beside the bridge's.
/// An operation an endpoint does not know runs as at-most-once whatever it was approved as.
fn operation_descriptors(
    platform: Platform,
) -> rtk_bridges::Result<Vec<rtk_policy::OperationDescriptor>> {
    let mut known = rtk_bridges::outbound::operation_descriptors(platform)?;
    // Asked once per platform; an operation is registered once.
    if platform == Platform::ORDER[0] {
        known.extend(rtkd_core::webhooks::operation_descriptors().unwrap());
    }
    Ok(known)
}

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

/// The road to a sink or a broker, which can be cut before anything reaches it or after the sink
/// has acted.
struct Road {
    state: Arc<AtomicU8>,
    task: tokio::task::JoinHandle<()>,
}
const OPEN: u8 = 0;
const CLOSED: u8 = 1;
const HOLD_TLS: u8 = 3;
const CONNECTING: u8 = 4;
const SWALLOWS_ANSWERS: u8 = 2;
/// The type of a TLS record that carries data, or in TLS 1.3 the client's last handshake message.
const ENCRYPTED: u8 = 23;
impl Road {
    async fn to(target: u16, port: u16) -> Self {
        let state = Arc::new(AtomicU8::new(OPEN));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        let current = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut near, _)) = listener.accept().await else {
                    continue;
                };
                let state = current.clone();
                tokio::spawn(async move {
                    if state
                        .compare_exchange(HOLD_TLS, CONNECTING, Ordering::SeqCst, Ordering::SeqCst)
                        .is_ok()
                    {
                        while state.load(Ordering::SeqCst) == CONNECTING {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                    if state.load(Ordering::SeqCst) == CLOSED {
                        return;
                    }
                    let closed = async {
                        while state.load(Ordering::SeqCst) != CLOSED {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    };
                    let mut far = tokio::net::TcpStream::connect(("127.0.0.1", target))
                        .await
                        .unwrap();
                    if state.load(Ordering::SeqCst) == OPEN {
                        tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                            () = closed => {}
                        }
                        return;
                    }
                    // Let the handshake and the request through. What the sink says from the client's
                    // first encrypted record on goes nowhere, and then the connection ends.
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let (mut up, mut down) = (vec![0; 65536], vec![0; 65536]);
                    let (mut records, mut encrypted, mut swallowed) = (Vec::new(), false, false);
                    loop {
                        tokio::select! {
                            read = near.read(&mut up) => match read {
                                Ok(0) | Err(_) => return,
                                Ok(read) => {
                                    // One read can hold a part of a record, or several.
                                    records.extend_from_slice(&up[..read]);
                                    while let [kind, _, _, high, low, ..] = records[..] {
                                        encrypted |= kind == ENCRYPTED;
                                        let len = usize::from(u16::from_be_bytes([high, low]));
                                        if records.len() < 5 + len {
                                            break;
                                        }
                                        records.drain(..5 + len);
                                    }
                                    far.write_all(&up[..read]).await.unwrap();
                                }
                            },
                            read = far.read(&mut down) => match read {
                                Ok(0) | Err(_) => return,
                                Ok(read) if !encrypted => {
                                    near.write_all(&down[..read]).await.unwrap();
                                }
                                Ok(_) => swallowed = true,
                            },
                            () = tokio::time::sleep(Duration::from_secs(1)), if swallowed => return,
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
    /// Whose controls the broker keeps from Alice.
    withheld: sdk::withheld::Withheld,
    sink: WebhookSink,
    road: Road,
    broker: Road,
    url: String,
    alice: Daemon,
    /// Taken where a journey stops and starts it.
    worker: std::sync::Mutex<Option<WebhookWorker>>,
    bob: Daemon,
    custody: Custody,
    _state: tempfile::TempDir,
    _fresh: world::Fresh,
}
impl Running {
    async fn start(webhooks: &str, custody: Option<Custody>) -> Self {
        Self::start_as(rtk_proto::PrincipalKind::Human, webhooks, custody).await
    }
    /// The same, where Alice is a principal of `kind`.
    async fn start_as(
        kind: rtk_proto::PrincipalKind,
        webhooks: &str,
        custody: Option<Custody>,
    ) -> Self {
        Self::with_solo(kind, webhooks, custody, false).await
    }
    async fn with_solo(
        kind: rtk_proto::PrincipalKind,
        webhooks: &str,
        custody: Option<Custody>,
        named: bool,
    ) -> Self {
        let clock = OffsetClock::default();
        let mut base = Base::build_as(Arc::new(clock.clone()), Platform::Slack, kind).await;
        // Alice's daemon reaches its broker over a road that can be cut.
        let port = rtk_testkit::free_port();
        let broker = Road::to(base.world.port, port).await;
        let withheld = sdk::withheld::Withheld::default();
        let client = Arc::new(rtk_sdk::BrokerClient::start_bootstrap(
            base.alice.endpoint.clone(),
            sdk::withheld::Withholding {
                inner: base.world.connector_at(port),
                of: withheld.clone(),
            },
        ));
        let direct = std::mem::replace(&mut base.a, client);
        Arc::into_inner(direct)
            .expect("nobody else uses her connection yet")
            .close()
            .await;
        base.a.connected(sdk::WAIT).await.unwrap();
        base.a.flush();
        let sink = WebhookSink::start(&base.world.ca).await;
        let road = Road::to(sdk::port_of(&sink.url()), base.world.hook_port).await;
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
                server_rotations: Vec::new(),
                endpoint: format!("wss://127.0.0.1:{}/v1/ws", base.world.port),
                ca: base.world.ca.cert_der().to_vec(),
                broker: base.alice.endpoint.secret_sequencer_key(),
                anchor: rtk_sdk::local_broker::TrustAnchor {
                    org: base.world.pki.org,
                    root: base.world.pki.root.verifying_key(),
                    authorities: vec![base.world.pki.authority_cert.clone()],
                    namespace: None,
                    probationary: false,
                    generation: 0,
                    signers: None,
                },
                addresses: vec!["127.0.0.1".parse().unwrap()],
                behind_proxy: false,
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
            // It may reach the sink, for what is signed and sent from there.
            None => Custody::start(&base.world.ca, std::slice::from_ref(&origin)).await,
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
        if named {
            runtime
                .endpoint()
                .create_named_space(
                    rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Solo),
                    rtk_sdk::SpaceKind::Solo,
                    rtk_sdk::space_management::CreationOptions {
                        name: "private notes".into(),
                        policy: None,
                        confidentiality: rtk_types::Confidentiality::Sealed,
                        discoverability: rtk_types::Discoverability::Private,
                        default_burn: None,
                        retention: None,
                        group: Default::default(),
                        witness_k: None,
                        kt_max_staleness: None,
                        verified_within: None,
                    },
                )
                .await
                .unwrap();
        }
        let (solo, _) = runtime.ensure_solo().await.unwrap();
        runtime.publish_space(solo).await.unwrap();
        let worker = WebhookWorker::start(alice.context.clone(), custody.gate());
        let bob = Daemon::start_for(&base, &base.bob, base.b.clone()).await;
        let running = Self {
            url: format!("{origin}/hook"),
            _fresh: base.stay_fresh(),
            base,
            clock,
            withheld,
            sink,
            road,
            broker,
            alice,
            worker: std::sync::Mutex::new(Some(worker)),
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
        self.bob_says(DerivativeValue::Allow).await;
    }
    async fn bob_says(&self, value: DerivativeValue) {
        let published = self
            .bob
            .call::<ops::DerivativeConsentPublish>(&DerivativeConsentRequest {
                space: self.base.space,
                value,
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
        // Only an egress sink is somebody's that the space has to know.
        let run_by = |party: &str| (kind == WebhookKind::Egress).then(|| party.to_owned());
        let (operator, infrastructure) = (run_by("Acme Operations"), run_by("Acme Cloud"));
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
            operator,
            infrastructure,
            signing_handle: None,
            include: Vec::new(),
            ingest: None,
            approval: None,
            age_recipient: None,
        }
    }
    async fn explain(&self, registration: RegistrationId) -> rtk_api::dto::ExplainResult {
        completed(
            self.alice
                .call::<ops::Explain>(&rtk_api::dto::ExplainRequest {
                    target: rtk_api::dto::ExplainTarget::Webhook(registration),
                    diagram: false,
                })
                .await
                .reply,
        )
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
    /// Wait until `message` is shown as `state`.
    async fn becomes(
        &self,
        registration: RegistrationId,
        message: MessageRef,
        state: WebhookUndeliveredState,
    ) -> rtk_api::dto::WebhookUndelivered {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            let row = self.undelivered(registration, message).await;
            match row {
                Some(row) if row.state == state => return row,
                row => assert!(
                    tokio::time::Instant::now() < deadline,
                    "not {state:?} but {row:?}"
                ),
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    /// A reconciler's word on the delivery `row` shows.
    async fn reconciles(
        &self,
        row: &rtk_api::dto::WebhookUndelivered,
        resolution: rtk_proto::Resolution,
    ) {
        let reply = self
            .alice
            .call::<ops::Reconcile>(&ReconcileRequest {
                request: row.request.expect("the request a reconciler names"),
                attempt: None,
                resolution,
                note: "asked the sink's operator".into(),
            })
            .await
            .reply;
        assert_eq!(outcome(reply), Outcome::DurablyQueued);
    }
    /// Wait until the sink has received `count` deliveries, of which the last is `message`'s.
    async fn sent_again(
        &self,
        id: RegistrationId,
        message: MessageRef,
        count: usize,
    ) -> Vec<Delivery> {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        while self.sink.deliveries().len() < count {
            assert!(
                tokio::time::Instant::now() < deadline,
                "not sent again: {:?}",
                self.undelivered(id, message).await
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        self.sink.deliveries()
    }
    /// Whether Alice's endpoint still keeps `words` with its webhooks.
    fn keeps(&self, words: &str) -> bool {
        holds(
            &self.alice.context.state_dir.join("webhooks"),
            words.as_bytes(),
        )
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
    async fn stop_worker(&self) {
        let worker = self.worker.lock().unwrap().take();
        if let Some(worker) = worker {
            worker.shutdown().await;
        }
    }
    fn start_worker(&self) {
        *self.worker.lock().unwrap() = Some(WebhookWorker::start(
            self.alice.context.clone(),
            self.custody.gate(),
        ));
    }
    async fn close(self) {
        self.stop_worker().await;
        let state = &self.alice.context.state_dir;
        assert_eq!(
            rtk_testkit::unportable_names(state).unwrap(),
            Vec::<std::path::PathBuf>::new()
        );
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
/// `delivery` as a hostile broker would send it: the same event under the broker's own signature.
fn by_the_broker(mut delivery: Delivery) -> Delivery {
    use ed25519_dalek::Signer as _;
    let content = [
        header(&delivery, "webhook-id").as_bytes(),
        b".",
        header(&delivery, "webhook-timestamp").as_bytes(),
        b".",
        &delivery.body,
    ]
    .concat();
    let signature = ed25519_dalek::SigningKey::from_bytes(&random()).sign(&content);
    let signature = data_encoding::BASE64.encode(&signature.to_bytes());
    delivery.headers.insert(
        "webhook-signature",
        format!("v1a,{signature}").parse().unwrap(),
    );
    delivery
}
fn random() -> [u8; 32] {
    let mut bytes = [0; 32];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut bytes);
    bytes
}
/// The text a Standard Webhooks secret is handed over as, assembled so that none is in the source.
fn shared_secret(raw: &[u8; 32]) -> String {
    ["whs", "ec_", &data_encoding::BASE64.encode(raw)].concat()
}
fn raw_secret(text: &str) -> Vec<u8> {
    let encoded = text.strip_prefix(["whs", "ec_"].concat().as_str()).unwrap();
    data_encoding::BASE64.decode(encoded.as_bytes()).unwrap()
}
fn tag(key: &[u8], id: &str, timestamp: &str, body: &[u8]) -> String {
    use hmac::{KeyInit, Mac};
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
    mac.update(format!("{id}.{timestamp}.").as_bytes());
    mac.update(body);
    format!(
        "v1,{}",
        data_encoding::BASE64.encode(&mac.finalize().into_bytes())
    )
}
/// How many of `secrets` signed a delivery, as a sink that shares them would find.
fn tagged_by(delivery: &Delivery, secrets: &[&[u8]]) -> usize {
    let presented: Vec<&str> = header(delivery, "webhook-signature").split(' ').collect();
    assert!(presented.iter().all(|entry| entry.starts_with("v1,")));
    secrets
        .iter()
        .filter(|secret| {
            let expected = tag(
                secret,
                header(delivery, "webhook-id"),
                header(delivery, "webhook-timestamp"),
                &delivery.body,
            );
            presented.contains(&expected.as_str())
        })
        .count()
}
/// What a Standard Webhooks sender that shares `secret` posts.
fn standard_event(secret: &[u8], id: &str, at: i64, text: &str) -> Callback {
    let body = serde_json::json!({"type": "alarm", "text": text});
    signed_event(secret, id, at, &body)
}
/// The same with a body of its own.
fn signed_event(secret: &[u8], id: &str, at: i64, body: &serde_json::Value) -> Callback {
    let body = body.to_string().into_bytes();
    let mut headers = http::HeaderMap::new();
    for (name, value) in [
        ("webhook-id", id.to_owned()),
        ("webhook-timestamp", at.to_string()),
        ("webhook-signature", tag(secret, id, &at.to_string(), &body)),
    ] {
        headers.insert(name, value.parse().unwrap());
    }
    Callback { headers, body }
}
fn bound(
    adapter: &str,
    operation: &str,
    origin: &str,
    parameters: &[(&str, ParameterRule)],
    effect: EffectClass,
) -> UseClause {
    let mut parameters: std::collections::BTreeMap<_, _> = parameters
        .iter()
        .map(|(name, rule)| ((*name).to_owned(), rule.clone()))
        .collect();
    parameters.insert(
        "content_sha256".into(),
        ParameterRule::Text { max_bytes: 64 },
    );
    UseClause {
        name: format!("bound:{adapter}:{operation}"),
        form: UseForm::Bound {
            adapter: adapter.into(),
            operation: operation.into(),
            domain: "standard-webhooks-hmac".into(),
        },
        destination: Destination::Origin {
            origin: origin.into(),
            identity_pin: [0; 32],
        },
        // As the daemon's own policy has it: no adapter of a shipped custodian is reviewed.
        class: UseClass::Mediated(MraClass::Mra4),
        parameters,
        effect,
        charged: false,
        response_alphabet: rtk_secrets::ledger::Charge::bits(1).unwrap(),
        rate: Some(rtk_secrets::budget::Rate {
            count: 10_000,
            per: DurationMs::from_mins(1),
        }),
        twin: None,
    }
}
/// The one thing a `compat-hmac` secret is for: whole events to this path of this sink.
fn deliveries(origin: &str, path: &str) -> UseClause {
    bound(
        "webhook-v1",
        "deliver_event",
        origin,
        &[
            ("path", ParameterRule::Enumeration([path.to_owned()].into())),
            ("msg_id", ParameterRule::Text { max_bytes: 128 }),
            ("repeat", ParameterRule::Boolean),
        ],
        EffectClass::E3,
    )
}
fn verdicts(origin: &str) -> UseClause {
    bound(
        "webhook-verify",
        "verify",
        origin,
        &[
            ("msg_id", ParameterRule::Text { max_bytes: 512 }),
            (
                "timestamp",
                ParameterRule::Integer {
                    min: 0,
                    max: 17_179_869_184,
                },
            ),
            ("signature", ParameterRule::Text { max_bytes: 2048 }),
        ],
        EffectClass::E1,
    )
}
/// The same for a sender with a convention of its own, whose tag is hexadecimal.
fn verdicts_by(operation: &str, origin: &str) -> UseClause {
    let mut parameters = vec![("signature", ParameterRule::Text { max_bytes: 64 })];
    if operation == "verify_stripe" {
        let (min, max) = (0, 17_179_869_184);
        parameters.push(("timestamp", ParameterRule::Integer { min, max }));
    }
    bound(
        "webhook-verify",
        operation,
        origin,
        &parameters,
        EffectClass::E1,
    )
}
/// The whole event `id` as a daemon writes it of a message.
#[cfg(all(feature = "test-support", feature = "remote-custodian"))]
fn written(id: &str) -> Vec<u8> {
    use rtk_webhooks::event::{Content, Egress, EventId, FrozenEvent};
    FrozenEvent::egress(
        Egress {
            id: EventId::new(id).unwrap(),
            source: "ratatoskr:principal/one",
            created: rtk_types::Timestamp::from_millis(1_700_000_000_000),
            message: MessageRef {
                space: SpaceId::from_bytes([1; 16]),
                seq: rtk_types::Seq(1),
                header_digest: rtk_types::HeaderDigest::from_bytes([1; 32]),
            },
            ledger: rtk_proto::LedgerId([1; 16]),
            provenance: "member",
            kind: &rtk_types::Kind::Text,
            content: Content::Text("the build is green"),
            attachment_handles: &[],
            burn: &rtk_types::BurnClass::none(),
            burn_by: None,
        },
        None,
    )
    .unwrap()
    .bytes()
    .to_vec()
}
/// Cancelling runs of one repository, which the forge accepts with 202 and nothing else.
#[cfg(all(feature = "test-support", feature = "remote-custodian"))]
fn cancellations(origin: &str) -> UseClause {
    let fixed = |value: &str| ParameterRule::Enumeration([value.to_owned()].into());
    let mut clause = bound(
        "github-actions",
        "cancel_run",
        origin,
        &[
            ("owner", fixed("north")),
            ("repo", fixed("road")),
            ("run_id", ParameterRule::Integer { min: 1, max: 100 }),
        ],
        EffectClass::E3,
    );
    clause.parameters.remove("content_sha256");
    clause.form = UseForm::Bound {
        adapter: "github-actions".into(),
        operation: "cancel_run".into(),
        domain: "ci".into(),
    };
    clause
}
fn json(delivery: &Delivery) -> serde_json::Value {
    serde_json::from_slice(&delivery.body).unwrap()
}
/// Whether any file under `directory` contains `needle`.
fn holds(directory: &std::path::Path, needle: &[u8]) -> bool {
    let mut stack = vec![directory.to_owned()];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                stack.push(entry.path());
            } else if let Ok(bytes) = std::fs::read(entry.path())
                && bytes.windows(needle.len()).any(|window| window == needle)
            {
                return true;
            }
        }
    }
    false
}
fn page(space: SpaceId) -> PageRequest {
    PageRequest {
        space: Some(space),
        cursor: None,
        limit: 50,
    }
}

#[test]
fn concurrent_registrations_can_both_use_the_same_carrier() {
    world::on_large_stack(register_both);
}

async fn register_both() {
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    r.stop_worker().await;
    let (carrier, _) = r
        .alice
        .context
        .endpoint()
        .unwrap()
        .ensure_solo()
        .await
        .unwrap();
    let owner = &r.base.alice.endpoint;
    let other = owner.clone();
    let client = &r.base.a;
    let keyed = "rtk.webhooks.egress.keyed";
    let tolerant = "rtk.webhooks.egress.tolerant";
    let rights = |op: &str| vec![rtk_policy::Right::new(op).unwrap()];
    // Poll both registrations on the same task before either gets a turn
    // to process the broker's reply and save the new owner role.
    let (first, second) = tokio::join!(
        owner.authorize_outbound_ops(client, carrier, rights(keyed)),
        other.authorize_outbound_ops(client, carrier, rights(tolerant)),
    );
    first.unwrap();
    second.unwrap();
    for (id, op) in [(1, keyed), (2, tolerant)] {
        owner
            .submit_outbound(
                client,
                carrier,
                r.base.alice.principal,
                op.into(),
                vec![],
                rtk_types::RequestId::from_bytes([id; 16]),
                owner.now(),
            )
            .await
            .unwrap();
    }
    r.close().await;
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
    // PRD §5.1: nothing is registered by a device that has not heard for a while what was revoked.
    r.clock.advance(DurationMs::from_mins(10));
    assert_eq!(
        outcome(r.alice.call::<ops::WebhookRegister>(&request).await.reply),
        Outcome::PolicyInputStale,
        "registering needs current authority"
    );
    r.base.pass_time(&r.clock, DurationMs::from_mins(0)).await;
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
    // What was said meanwhile is told once the origin is proven. The first attempt fails; the
    // retry is the same event under a fresh timestamp.
    r.sink.queue_reply(Answer::Fail(500));
    let view = r.prove(&view).await;
    assert_eq!(view.state, WebhookState::Verified);
    let seen = r.sink.wait_for(2, PATIENCE).await;
    assert_eq!(
        header(&seen[0], "webhook-id"),
        header(&seen[1], "webhook-id")
    );
    assert_eq!(seen[0].body, seen[1].body);
    awaited("signed ping acceptance", || async {
        r.view(view.registration).await.last_ping_delivery.is_some()
    })
    .await;
    let inspected = r.view(view.registration).await;
    assert_eq!(inspected.last_ping_possible_duplicates, Some(1));
    let claim = inspected.last_ping_delivery.unwrap().decode().unwrap();
    let receipt = claim
        .verify(&r.base.world.pki.broker.verifying_key())
        .unwrap();
    assert_eq!(receipt.kind(), rtk_proto::ReceiptKind::WebhookDelivered);
    let inventory = completed(
        r.bob
            .call::<ops::SpaceInventory>(&rtk_api::dto::SpaceRequest {
                space: r.base.space,
            })
            .await
            .reply,
    );
    assert!(inventory.exported_objects.contains(&format!(
        "broker saw a 2xx response for ping {}",
        view.registration
    )));
    let trace = r.explain(view.registration).await.registration.unwrap();
    assert_eq!(trace.notices.len(), 1);
    assert_eq!(trace.notices[0].at, receipt.observed_at());
    assert_eq!(trace.deliveries, trace.notices);
    assert_eq!(
        receipt.subject(),
        &rtk_proto::ReceiptSubject::Ping {
            possible_duplicates: Some(1),
            registration: view.registration,
            event: header(&seen[1], "webhook-id").to_owned()
        }
    );
    r.says("the launch code is swordfish", |_| {}).await;
    let seen = r.sink.wait_for(3, PATIENCE).await;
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

    // A space can refuse webhooks altogether, whatever rights its members hold (§17.3). One it had
    // tells its sink nothing more.
    r.grant(&["webhook:register:egress", "webhook:register:ingest"])
        .await;
    let last = completed(r.alice.call::<ops::WebhookRegister>(&request).await.reply);
    r.prove(&last).await;
    r.says("while webhooks are allowed", |_| {}).await;
    let before = r.sink.wait_for(before + 1, PATIENCE).await.len();
    let mut policy = r
        .base
        .alice
        .endpoint
        .managed_policy(r.base.space)
        .await
        .unwrap()
        .policy;
    policy.webhooks_allowed = false;
    r.base
        .change_policy(rtk_sdk::space_management::PolicyChange {
            policy: Some(policy),
            ..Default::default()
        })
        .await;
    for kind in [WebhookKind::Ping, WebhookKind::Egress, WebhookKind::Ingest] {
        let told = format!("{kind:?}");
        assert_eq!(
            outcome(
                r.alice
                    .call::<ops::WebhookRegister>(&r.request(kind))
                    .await
                    .reply
            ),
            Outcome::PolicyDenied,
            "{told}"
        );
    }
    r.says("and once they are not", |_| {}).await;
    tokio::time::sleep(ROUND).await;
    assert_eq!(r.sink.deliveries().len(), before);
    r.close().await;
}

async fn withdraw_capability(r: &Running, id: rtk_types::CapabilityId) {
    let withdrawal = rtk_api::dto::CapabilityWithdrawRequest {
        statement: Rce::new(
            &Signed::sign(
                rtk_policy::CapabilityWithdrawal {
                    capability: id,
                    withdrawn_at: r.base.alice.endpoint.now(),
                    reason: "retired capability".into(),
                },
                &r.base.world.pki.release,
            )
            .unwrap(),
        )
        .unwrap(),
    };
    completed(
        r.alice
            .call::<ops::CapabilityWithdraw>(&withdrawal)
            .await
            .reply,
    );
}

#[test]
fn withdrawing_ping_stops_a_pending_retry_and_still_allows_removal() {
    world::on_large_stack(withdraw_ping);
}
async fn withdraw_ping() {
    use rtk_api::dto::{PreflightAction, PreflightRequest};
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    r.grant(&["webhook:register:ping"]).await;
    let request = r.request(WebhookKind::Ping);
    let preview = PreflightRequest {
        action: PreflightAction::Webhook(request.clone()),
        cached_only: true,
    };
    completed(r.alice.call::<ops::Preflight>(&preview).await.reply);
    let view = completed(r.alice.call::<ops::WebhookRegister>(&request).await.reply);
    let registration = view.registration;
    r.says("queued", |_| {}).await;
    r.sink.queue_reply(Answer::Fail(500));
    r.prove(&view).await;
    r.sink.wait_for(1, PATIENCE).await;
    let id: rtk_types::CapabilityId = "webhook.ping".parse().unwrap();
    withdraw_capability(&r, id.clone()).await;
    let denied = Outcome::CapabilityWithdrawn { id };
    assert_eq!(
        outcome(r.alice.call::<ops::Preflight>(&preview).await.reply),
        denied
    );
    assert_eq!(
        outcome(r.alice.call::<ops::WebhookRegister>(&request).await.reply),
        denied
    );
    let target = RegistrationRequest { registration };
    assert_eq!(
        outcome(r.alice.call::<ops::WebhookVerify>(&target).await.reply),
        denied
    );
    assert_eq!(
        outcome(
            r.alice
                .call::<ops::WebhookRotate>(&WebhookRotateRequest {
                    registration,
                    signing_handle: None,
                    key: None,
                })
                .await
                .reply
        ),
        denied
    );
    r.says("after withdrawal", |_| {}).await;
    tokio::time::sleep(ROUND).await;
    assert_eq!(r.sink.deliveries().len(), 1);
    assert_eq!(r.view(registration).await.state, WebhookState::Removed);
    completed(r.alice.call::<ops::WebhookRemove>(&target).await.reply);
    r.close().await;
}

#[test]
fn a_ping_carries_what_its_registrant_added_under_a_secret_shown_once() {
    world::on_large_stack(shared_ping);
}
async fn shared_ping() {
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    r.grant(&["webhook:register:ping"]).await;
    let view = completed(
        r.alice
            .call::<ops::WebhookRegister>(&WebhookRegisterRequest {
                signing: WebhookSigning::CompatHmac,
                include: vec![PingField::Kind, PingField::WakeGranted],
                ..r.request(WebhookKind::Ping)
            })
            .await
            .reply,
    );
    let first = raw_secret(view.secret.as_ref().expect("shown when it is made"));
    assert!(
        view.signing_keys.is_empty(),
        "a shared secret has no public part"
    );
    let shown = r.view(view.registration).await;
    assert_eq!(shown.secret, None, "and never again");
    let declaration = shown.declaration.unwrap();
    for told in [
        "both sides can forge it",
        "what kind of message",
        "wake level",
        "A ping is a signal and authorizes nothing",
        // In exactly these words (PRD §17.3 "Burn and webhooks", 6).
        "A sink's own retention cannot be controlled.",
    ] {
        assert!(declaration.contains(told), "{told:?} in {declaration}");
    }
    let view = r.prove(&view).await;
    assert_eq!((view.state, view.secret), (WebhookState::Verified, None));

    r.sink.queue_reply(Answer::Fail(500));
    r.says("wake up", |compose| {
        compose.wake = rtk_types::WakeLevel::Normal;
        compose.wake_targets = [r.base.alice.principal].into();
    })
    .await;
    let seen = r.sink.wait_for(2, PATIENCE).await;
    assert_eq!(seen[0].body, seen[1].body);
    for delivery in &seen {
        assert_eq!(tagged_by(delivery, &[&first]), 1);
        let data = json(delivery)["data"].clone();
        assert_eq!(data["kind"], "text");
        assert_eq!(data["wake_granted"], "normal");
        assert!(!String::from_utf8_lossy(&delivery.body).contains("wake up"));
    }
    // A burn-classed message: the sink learns that there was activity, and nothing else.
    r.says("this one burns", |compose| {
        compose.wake = rtk_types::WakeLevel::Normal;
        compose.wake_targets = [r.base.alice.principal].into();
        compose.burn = Some(burning(rtk_types::BurnTrigger::AfterDuration {
            after: DurationMs::from_hours(1),
        }));
    })
    .await;
    let seen = r.sink.wait_for(3, PATIENCE).await;
    let data = json(&seen[2])["data"].clone();
    let mut told: Vec<_> = data.as_object().unwrap().keys().cloned().collect();
    told.sort();
    assert_eq!(told, ["space", "subscription"]);

    // A hostile broker holds the secret and can say that something urgent happened. Alice, whose
    // sink this is, looks into the space with her own access, finds nothing granted, and no model
    // of hers starts.
    let alice = &r.base.alice.endpoint;
    world::catch_up(&r.base.alice, r.base.space, &r.base.bob).await;
    while !alice.take_wakes(16).await.unwrap().is_empty() {}
    let known = alice.history(r.base.space).await.unwrap().len();
    let mut forged = seen[0].clone();
    let mut body = json(&forged);
    body["id"] = "forged".into();
    body["data"]["cursor"] = 1_000_000.into();
    body["data"]["wake_granted"] = "urgent".into();
    forged.body = body.to_string().into_bytes().into();
    let signature = tag(
        &first,
        "forged",
        header(&forged, "webhook-timestamp"),
        &forged.body,
    );
    let sent = &mut forged.headers;
    sent.insert("webhook-id", "forged".parse().unwrap());
    sent.insert("webhook-signature", signature.parse().unwrap());
    assert_eq!(tagged_by(&forged, &[&first]), 1, "the sink believes it");
    world::catch_up(&r.base.alice, r.base.space, &r.base.bob).await;
    assert!(alice.take_wakes(16).await.unwrap().is_empty());
    assert_eq!(alice.history(r.base.space).await.unwrap().len(), known);

    // Both secrets sign while the replaced one retires.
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
    let second = raw_secret(rotated.secret.as_ref().unwrap());
    assert_ne!(first, second);
    r.says("after the rotation", |_| {}).await;
    let seen = r.sink.wait_for(4, PATIENCE).await;
    assert_eq!(tagged_by(&seen[3], &[&first, &second]), 2);
    // The broker derives its secrets and wrote neither down.
    for secret in [&first, &second] {
        let text = data_encoding::BASE64.encode(secret);
        assert!(!holds(r.base.world.dir.path(), text.as_bytes()));
        assert!(!holds(r.base.world.dir.path(), secret));
    }
    r.close().await;
}

/// AT-15, AT-19 and AT-37 (PRD §7.11, §10.3): `secret.use` through the operation dispatch the
/// local API serves, with a custodian reached as one on another machine. An operation without
/// an external effect answers its projection. One with an effect is journaled under the caller's
/// request first: the same call again reads its outcome and the sink sees nothing new, and another
/// call may not take its request. What the policy or the adapter does not allow is refused before
/// anything is sent, and the value is in nothing the endpoint keeps. A reply that the adapter
/// rejects leaves the outcome unknown on the custodian's record as on the endpoint's, and a use
/// that began is never answered as one that did not happen because the secret has ended since.
/// SC-1 is in force only for a custodian that stands on another machine (§17.5): with the same one
/// on the daemon's own machine, nothing is used.
#[cfg(all(feature = "test-support", feature = "remote-custodian"))]
#[test]
fn a_caller_uses_a_bound_secret_through_the_local_api() {
    world::on_large_stack(local_use);
}
#[cfg(all(feature = "test-support", feature = "remote-custodian"))]
async fn local_use() {
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    r.grant(&["secret:use", "reconcile"]).await;
    let origin = r.url.strip_suffix("/hook").unwrap().to_owned();
    let custody = Custody::claiming(
        rtk_types::CustodianClass::Sc1,
        &r.base.world.ca,
        std::slice::from_ref(&origin),
    )
    .await;
    let raw = random();
    let mut verify = verdicts(&origin);
    verify.rate.as_mut().unwrap().count = 2;
    let handle = custody
        .secret(
            &r.alice.context.state_dir,
            &r.base.alice,
            r.base.space,
            rtk_types::SecretKind::MacKey,
            shared_secret(&raw).as_bytes(),
            vec![deliveries(&origin, "/hook"), verify],
        )
        .await;
    // Before the daemon opens its key store, which then is its own.
    let token = data_encoding::HEXLOWER.encode(&random());
    let forge = custody
        .secret(
            &r.alice.context.state_dir,
            &r.base.alice,
            r.base.space,
            rtk_types::SecretKind::Token,
            token.as_bytes(),
            vec![cancellations(&origin)],
        )
        .await;
    let mut context = (*r.alice.context).clone();
    let peer = |remote| Some(rtkd_core::custody::CustodianPeer::Remote(Arc::new(remote)));
    context.custodian = peer(custody.remote(&context.state_dir, false).await);
    let beside = Arc::new(context.clone());
    context.custodian = peer(custody.remote(&context.state_dir, true).await);
    let context = Arc::new(context);
    let fresh = || {
        r.base
            .alice
            .endpoint
            .now()
            .saturating_add(DurationMs::from_mins(5))
    };
    let asked = async |context: Arc<rtkd_core::ops::DispatchContext>,
                       deadline: rtk_types::Timestamp,
                       id: u8,
                       use_name: &str,
                       parameters: serde_json::Value,
                       body: &[u8]| {
        let request = rtk_api::Request::SecretUse(rtk_api::dto::SecretUseRequest {
            space: r.base.space,
            request: rtk_types::RequestId::from_bytes([id; 16]),
            handle,
            use_name: use_name.into(),
            args: serde_json::json!({
                "parameters": parameters,
                "content_base64": data_encoding::BASE64.encode(body),
            }),
            deadline,
        });
        let answer = rtkd_core::ops::dispatch(rtk_api::OperationId::SecretUse, request, context)
            .await
            .unwrap();
        serde_json::from_value::<rtk_api::dto::Response<rtk_api::dto::SecretUseResult>>(answer)
            .unwrap()
            .reply
    };
    let within = async |deadline: rtk_types::Timestamp,
                        id: u8,
                        use_name: &str,
                        parameters: serde_json::Value,
                        body: &[u8]| {
        asked(context.clone(), deadline, id, use_name, parameters, body).await
    };
    let call = async |id: u8, use_name: &str, parameters: serde_json::Value, body: &[u8]| {
        within(fresh(), id, use_name, parameters, body).await
    };

    let body = br#"{"built":true}"#;
    // Even a refused delivery can bind its request ID. Keep 9 and 10
    // for the cancellations whose replies are lost below.
    let refused = asked(
        beside,
        fresh(),
        11,
        "bound:webhook-v1:deliver_event",
        serde_json::json!({"path": "/hook", "msg_id": "event-0", "repeat": false}),
        body,
    )
    .await;
    assert_eq!(outcome(refused), Outcome::UnsupportedForRecipient);

    // No external effect: the verdict on a signature made here, with the same secret.
    let now = r.base.alice.endpoint.now().as_millis() / 1000;
    let signature = |id: &str| {
        let signed = [format!("{id}.{now}.").as_bytes(), body].concat();
        format!(
            "v1,{}",
            data_encoding::BASE64.encode(&rtk_crypto::hmac_sha256(&raw, &signed))
        )
    };
    // The bound operation is MRA-4 too. Its form permits a use and its own
    // policy specifies E1. Preview must not perform the verification.
    let preview = rtk_api::dto::PreflightRequest {
        action: rtk_api::dto::PreflightAction::SecretUse(rtk_api::dto::SecretUseRequest {
            space: r.base.space,
            request: rtk_types::RequestId::from_bytes([1; 16]),
            handle,
            use_name: "bound:webhook-verify:verify".into(),
            args: serde_json::json!({
                "parameters": {"msg_id":"event-1","timestamp":now,"signature":signature("event-1")},
                "content_base64": data_encoding::BASE64.encode(body),
            }),
            deadline: fresh(),
        }),
        cached_only: true,
    };
    let answer = rtkd_core::ops::dispatch(
        rtk_api::OperationId::Preflight,
        rtk_api::Request::Preflight(preview.clone()),
        context.clone(),
    )
    .await
    .unwrap();
    let response =
        serde_json::from_value::<rtk_api::dto::Response<rtk_api::dto::PreflightResult>>(answer)
            .unwrap();
    let Reply::Completed { result } = response.reply else {
        panic!("bound use preview")
    };
    assert_eq!(result.effect, EffectClass::E1);
    assert_eq!(result.secrets.len(), 1);
    assert_eq!(result.secrets[0].outcome, None);
    assert!(result.secrets[0].reveal_equivalent);
    assert!(
        custody
            .custodian
            .ledger(handle, 0)
            .await
            .unwrap()
            .is_empty()
    );
    for (id, valid) in [("event-1", true), ("event-2", false)] {
        let answer = call(
            1,
            "bound:webhook-verify:verify",
            serde_json::json!({
                "msg_id": id, "timestamp": now, "signature": signature("event-1"),
            }),
            body,
        )
        .await;
        let Reply::Completed { result } = answer else {
            panic!("{answer:?}")
        };
        assert_eq!(result.output["valid"], valid, "{:?}", result.output);
        assert_eq!(result.attempt, None);
        assert!(result.reveal_equivalent, "no adapter here is reviewed");
    }

    // H-SEC-11. Check the complete API reply after actual uses, including
    // the observed ledger and the diagram generated from the final metadata.
    {
        use rtk_testkit::canary::{Canary, CanaryScanner};
        let answer = rtkd_core::ops::dispatch(
            rtk_api::OperationId::Explain,
            rtk_api::Request::Explain(rtk_api::dto::ExplainRequest {
                target: rtk_api::dto::ExplainTarget::Secret(handle),
                diagram: true,
            }),
            context.clone(),
        )
        .await
        .unwrap();
        let scanner = CanaryScanner::new([Canary::new(raw.to_vec()).unwrap()]).unwrap();
        assert!(
            scanner
                .scan(&serde_json::to_vec(&answer).unwrap())
                .is_empty()
        );
        let result = &answer["reply"]["result"];
        assert!(
            result["secret"]["uses"]
                .as_array()
                .is_some_and(|uses| !uses.is_empty())
        );
        assert!(
            result["mermaid"]
                .as_str()
                .is_some_and(|source| source.contains("flowchart"))
        );
    }

    // The same new internal call now sees the full per-operation window.
    let answer = rtkd_core::ops::dispatch(
        rtk_api::OperationId::Preflight,
        rtk_api::Request::Preflight(preview),
        context.clone(),
    )
    .await
    .unwrap();
    let response: rtk_api::dto::Response<rtk_api::dto::PreflightResult> =
        serde_json::from_value(answer).unwrap();
    let Reply::Completed { result } = response.reply else {
        panic!("rate preview")
    };
    assert_eq!(
        result.secrets[0].outcome,
        Some(Outcome::SecretUseDenied {
            reason: Some(rtk_types::SecretUseDeniedReason::RateLimit),
        })
    );

    // An external effect, once, whoever asks again.
    let deliver = async |id: u8, body: &[u8]| {
        call(
            id,
            "bound:webhook-v1:deliver_event",
            serde_json::json!({"path": "/hook", "msg_id": "event-3", "repeat": false}),
            body,
        )
        .await
    };
    // What a daemon writes of a message, which alone this adapter signs.
    let event = written("event-3");
    let answer = deliver(2, &event).await;
    let Reply::Completed { result: first } = answer else {
        panic!("the first delivery: {answer:?}")
    };
    assert!(first.attempt.is_some());
    let delivered = r.sink.wait_for(1, PATIENCE).await.remove(0);
    assert_eq!(delivered.body, event);
    assert_eq!(header(&delivered, "webhook-id"), "event-3");
    let answer = deliver(2, &event).await;
    let Reply::Completed { result: again } = answer else {
        panic!("the same call again: {answer:?}")
    };
    assert_eq!(again.output, first.output);
    // What it returned is the caller's. Bob, another member, is outside the audience of the call, so
    // its request and its result are not for him (§6.3). He reads that each attempt ended, the refused
    // one's too, but the secret's use ledger is only for its creator and recipients (§7.11).
    let told = async || {
        let bob = &r.base.bob.endpoint;
        let (mut details, mut results, mut uses) = (Vec::new(), 0, Vec::new());
        for row in bob.history(r.base.space).await.unwrap() {
            match bob.body(row.message).await.map(|body| body.payload) {
                Ok(rtk_proto::Payload::Result(_)) => results += 1,
                Ok(rtk_proto::Payload::Control(rtk_proto::ControlPayload::OutcomeDetails {
                    attempt_id,
                    details: told,
                })) => details.push((
                    attempt_id,
                    rtk_codec::from_slice::<rtk_sdk::ExternalResponse>(&told).unwrap(),
                )),
                Ok(rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                    name,
                    body,
                })) if name == "rtk.secret.use-ledger/1" => {
                    let entry: rtk_proto::Signed<rtk_custodian::UseLedgerEntry> =
                        rtk_codec::from_slice(&body).unwrap();
                    if entry.statement.attempt == first.attempt {
                        uses.push((entry.statement.handle, entry.statement.outcome));
                    }
                }
                _ => {}
            }
        }
        (details, results, uses)
    };
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while told().await.0.len() < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let nothing = rtk_sdk::ExternalResponse {
        status: None,
        body: Vec::new(),
    };
    let (details, results, uses) = told().await;
    let [(refused, of_refused), (made, of_made)] = &details[..] else {
        panic!("one report for each attempt: {details:?}");
    };
    assert_ne!(Some(*refused), first.attempt);
    assert_eq!(Some(*made), first.attempt);
    assert_eq!((of_refused, of_made), (&nothing, &nothing));
    assert_eq!(results, 0, "the result is not for another member");
    assert!(uses.is_empty(), "another member must not read this use");
    let alice = &r.base.alice.endpoint;
    let mut own = Vec::new();
    for row in alice.history(r.base.space).await.unwrap() {
        if let Ok(envelope) = alice.body(row.message).await
            && let rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) =
                envelope.payload
            && name == "rtk.secret.use-ledger/1"
        {
            let entry: rtk_proto::Signed<rtk_custodian::UseLedgerEntry> =
                rtk_codec::from_slice(&body).unwrap();
            if entry.statement.attempt == first.attempt {
                own.push((entry.statement.handle, entry.statement.outcome));
            }
        }
    }
    assert_eq!(own, [(handle, None)], "the creator sees the use once");
    // Its deadline cannot make it a use that did not happen.
    let late = within(
        rtk_types::Timestamp::from_millis(1),
        2,
        "bound:webhook-v1:deliver_event",
        serde_json::json!({"path": "/hook", "msg_id": "event-3", "repeat": false}),
        &event,
    )
    .await;
    let Reply::Completed { result: late } = late else {
        panic!("the same call after its deadline: {late:?}")
    };
    assert_eq!((late.output, late.attempt), (first.output, first.attempt));
    assert_eq!(
        outcome(deliver(2, br#"{"built":false}"#).await),
        Outcome::CasConflict,
        "another call under the same request"
    );

    // Refused before anything is sent.
    let outside = Outcome::SecretUseDenied {
        reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter),
    };
    for (use_name, parameters) in [
        ("bound:webhook-v1:deliver", serde_json::json!({})),
        (
            "bound:webhook-v1:deliver_event",
            serde_json::json!({"path": "/hook", "msg_id": "e", "repeat": false, "content_sha256": ""}),
        ),
    ] {
        assert_eq!(outcome(call(3, use_name, parameters, body).await), outside);
    }
    assert!(matches!(
        outcome(
            call(
                4,
                "bound:webhook-v1:deliver_event",
                serde_json::json!({"path": "/elsewhere", "msg_id": "e", "repeat": false}),
                body,
            )
            .await
        ),
        Outcome::SecretUseDenied { .. }
    ));
    assert_eq!(r.sink.deliveries().len(), 1, "one delivery so far");
    let denied: Vec<_> = custody
        .custodian
        .ledger(handle, 0)
        .await
        .unwrap()
        .into_iter()
        .map(|signed| signed.statement)
        .filter(|entry| matches!(entry.outcome, Some(Outcome::SecretUseDenied { .. })))
        .map(|entry| (entry.use_name, entry.attempt, entry.stamp))
        .collect();
    assert!(
        denied
            .iter()
            .any(|(name, attempt, stamp)| name == "unknown-use"
                && attempt.is_none()
                && stamp.is_none()),
        "missing refused use: {denied:?}"
    );
    assert!(
        denied.iter().any(
            |(name, attempt, stamp)| name == "bound:webhook-v1:deliver_event"
                && attempt.is_none()
                && stamp.is_none()
        ),
        "missing path refusal: {denied:?}"
    );
    assert!(
        !rtk_sdk::secret_driver::bound::begun(
            &rtk_sdk::EffectRunner::new(alice.clone()),
            r.base.space,
            rtk_types::RequestId::from_bytes([4; 16])
        )
        .await,
        "the refused path never entered the effect journal"
    );

    // The sink takes the event, and this endpoint fails before it records that: nobody may read
    // that nothing happened, now or by asking again.
    let lost_event = written("event-4");
    let failing = async || {
        call(
            5,
            "bound:webhook-v1:deliver_event",
            serde_json::json!({"path": "/hook", "msg_id": "event-4", "repeat": false}),
            &lost_event,
        )
        .await
    };
    rtk_env::failpoints::set("executor.pb3", rtk_env::failpoints::Action::Error);
    let lost = failing().await;
    rtk_env::failpoints::remove("executor.pb3");
    assert!(
        matches!(outcome(lost), Outcome::OutcomeUnknown { .. }),
        "a use that happened"
    );
    assert!(matches!(
        outcome(failing().await),
        Outcome::OutcomeUnknown { .. }
    ));
    // Nor while this daemon has no broker, or after the call's deadline.
    let pki = &r.base.world.pki;
    let mut detached = (*context).clone();
    detached.endpoint = Some(Arc::new(
        rtkd_core::endpoint::EndpointRuntime::from_endpoint(
            r.base.alice.endpoint.clone(),
            pki.release.clone(),
            pki.root.verifying_key(),
            context.state_dir.clone(),
            None,
        )
        .await
        .unwrap(),
    ));
    for (context, deadline) in [
        (Arc::new(detached), fresh()),
        (context.clone(), rtk_types::Timestamp::from_millis(1)),
    ] {
        let again = asked(
            context,
            deadline,
            5,
            "bound:webhook-v1:deliver_event",
            serde_json::json!({"path": "/hook", "msg_id": "event-4", "repeat": false}),
            &lost_event,
        )
        .await;
        assert!(
            matches!(outcome(again), Outcome::OutcomeUnknown { .. }),
            "a use that began"
        );
    }

    // The forge took a request and its answer is not the one the adapter knows; it refused another.
    let cancel = async |id: u8, run: u8| {
        let request = rtk_api::Request::SecretUse(rtk_api::dto::SecretUseRequest {
            space: r.base.space,
            request: rtk_types::RequestId::from_bytes([id; 16]),
            handle: forge,
            use_name: "bound:github-actions:cancel_run".into(),
            args: serde_json::json!({
                "parameters": {"owner": "north", "repo": "road", "run_id": run},
            }),
            deadline: fresh(),
        });
        let answer =
            rtkd_core::ops::dispatch(rtk_api::OperationId::SecretUse, request, context.clone())
                .await
                .unwrap();
        outcome(
            serde_json::from_value::<rtk_api::dto::Response<rtk_api::dto::SecretUseResult>>(answer)
                .unwrap()
                .reply,
        )
    };
    let unknown = Outcome::OutcomeUnknown { reason: None };
    assert_eq!(cancel(6, 1).await, unknown, "an answer it does not know");
    assert_eq!(cancel(6, 1).await, unknown);
    r.sink.queue_reply(Answer::Fail(404));
    assert_eq!(cancel(7, 2).await, Outcome::Failed, "a refusal");
    let recorded: Vec<_> = custody
        .custodian
        .ledger(forge, 0)
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.statement.event == rtk_custodian::LedgerEvent::Use)
        .map(|entry| entry.statement.outcome)
        .collect();
    assert_eq!(
        recorded,
        [Some(unknown.clone()), Some(Outcome::Failed)],
        "the custodian's own record says the same"
    );

    // Lose the endpoint's last write after each reply. Only the 404 proves non-delivery.
    for (id, status) in [(9, 404), (10, 500)] {
        r.sink.queue_reply(Answer::Fail(status));
        rtk_env::failpoints::set("executor.pb3", rtk_env::failpoints::Action::Error);
        let lost = cancel(id, id).await;
        rtk_env::failpoints::remove("executor.pb3");
        assert_eq!(lost, unknown);
    }
    context.close_joins().await;
    context.resume_joins().await;
    let runner = rtk_sdk::EffectRunner::new(r.base.alice.endpoint.clone());
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while runner
        .standing(r.base.space, rtk_types::RequestId::from_bytes([9; 16]))
        .await
        .unwrap()
        != rtk_sdk::EffectStanding::NotDone
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "lost refusal was not settled"
        );
        tokio::time::sleep(ROUND).await;
    }
    assert!(matches!(
        runner
            .standing(r.base.space, rtk_types::RequestId::from_bytes([10; 16]))
            .await
            .unwrap(),
        rtk_sdk::EffectStanding::Started | rtk_sdk::EffectStanding::AwaitsReconciler
    ));
    context.close_joins().await;

    // The secrets end. What began before that is still answered by its record, and nothing else is.
    for handle in [handle, forge] {
        rtkd_core::ops::dispatch(
            rtk_api::OperationId::SecretRevoke,
            rtk_api::Request::SecretRevoke(rtk_api::dto::SecretRequest { handle }),
            context.clone(),
        )
        .await
        .unwrap();
    }
    assert_eq!(
        outcome(deliver(2, &event).await),
        unknown,
        "a use that happened"
    );
    assert_eq!(
        outcome(deliver(2, br#"{"built":false}"#).await),
        Outcome::CasConflict
    );
    assert_eq!(cancel(6, 1).await, unknown);
    assert_eq!(cancel(7, 2).await, Outcome::Failed);
    assert_eq!(
        outcome(deliver(8, body).await),
        Outcome::SecretUseDenied { reason: None },
        "a use that never began"
    );
    tokio::time::sleep(ROUND).await;
    assert_eq!(
        r.sink.deliveries().len(),
        6,
        "one delivery for each request"
    );
    assert!(!holds(&context.state_dir, shared_secret(&raw).as_bytes()));
    drop(context);
    r.close().await;
}

#[test]
fn a_shared_secret_webhook_is_signed_and_sent_from_custody() {
    world::on_large_stack(shared_egress);
}
async fn shared_egress() {
    let _serial = SERIAL.lock().await;
    // An agent's endpoint, as `rtk up` enrolls one: its use of the secret is on record as exposure.
    let r = Running::start_as(rtk_proto::PrincipalKind::Agent, "", None).await;
    r.grant(&["webhook:register:egress", "secret:use", "burn"])
        .await;
    let origin = r.url.strip_suffix("/hook").unwrap().to_owned();
    let secret = async |raw: &[u8; 32], path: &str| {
        r.custody
            .secret(
                &r.alice.context.state_dir,
                &r.base.alice,
                r.base.space,
                rtk_types::SecretKind::MacKey,
                shared_secret(raw).as_bytes(),
                vec![deliveries(&origin, path)],
            )
            .await
    };
    let (first, second) = (random(), random());
    let handle = secret(&first, "/hook").await;
    let next = secret(&second, "/hook").await;
    let elsewhere = secret(&random(), "/elsewhere").await;
    let request = WebhookRegisterRequest {
        stance: WebhookStance::E3AtMostOnce,
        signing: WebhookSigning::CompatHmac,
        signing_handle: Some(handle),
        selector: Some("kind:text kind:notice".into()),
        ..r.request(WebhookKind::Egress)
    };
    // No secret, and one for another path of the sink, are refused before anyone is asked.
    for (refused, expected) in [
        (None, Outcome::Malformed),
        (Some(elsewhere), Outcome::PolicyDenied),
    ] {
        assert_eq!(
            outcome(
                r.alice
                    .call::<ops::WebhookRegister>(&WebhookRegisterRequest {
                        signing_handle: refused,
                        ..request.clone()
                    })
                    .await
                    .reply
            ),
            expected
        );
    }
    let view = approved(&r, &request).await;
    let id = view.registration;
    let declaration = view.declaration.clone().unwrap();
    assert!(declaration.contains("both sides can forge it"));
    let view = r.prove(&view).await;
    assert_eq!(view.state, WebhookState::Verified);

    let sent = |delivery: &Delivery, text: &str, kind: &str| {
        let body = json(delivery);
        assert!(body["data"]["text"].as_str().unwrap().contains(text));
        assert_eq!(body["data"]["kind"], kind);
        assert_eq!(body["data"]["trust"], "untrusted");
        assert_eq!(body["id"], header(delivery, "webhook-id"));
    };
    r.says("the build is green", |_| {}).await;
    let seen = r.sink.wait_for(1, PATIENCE).await;
    assert_eq!(tagged_by(&seen[0], &[&first]), 1);
    sent(&seen[0], "the build is green", "text");
    // What members say is not only text (§17.3 "selected messages").
    r.says("", |compose| {
        compose.payload = rtk_proto::Payload::Notice(rtk_proto::NoticePayload {
            safety: false,
            text: "the bridge is closed".into(),
            scope: "north road".into(),
            expiry: r
                .base
                .bob
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            supersedes: None,
        });
    })
    .await;
    let seen = r.sink.wait_for(2, PATIENCE).await;
    sent(&seen[1], "the bridge is closed", "notice");

    // A refusal is final, and a lost answer is not guessed at.
    r.sink.queue_reply(Answer::Fail(404));
    let refused = r.says("no such hook", |_| {}).await;
    awaited("the refusal to be recorded", || async {
        r.undelivered(id, refused)
            .await
            .is_some_and(|row| row.state == WebhookUndeliveredState::Rejected)
    })
    .await;
    r.road.is(SWALLOWS_ANSWERS);
    let lost = r.says("restart the worker", |_| {}).await;
    awaited("the outcome to be unknown", || async {
        r.undelivered(id, lost)
            .await
            .is_some_and(|row| row.state == WebhookUndeliveredState::OutcomeUnknown)
    })
    .await;
    // Nothing reaches the sink at all: that is known, and it is tried again.
    r.road.is(CLOSED);
    let late = r.says("the late one", |_| {}).await;
    awaited("it to be waiting", || async {
        r.undelivered(id, late).await.is_some_and(|row| {
            row.state == WebhookUndeliveredState::Retrying && row.reason.is_some()
        })
    })
    .await;
    r.road.is(OPEN);
    awaited("the late one", || async {
        r.undelivered(id, late).await.is_none()
    })
    .await;
    let seen = r.sink.deliveries();
    assert_eq!(seen.len(), 5, "once each, and never the unknown one again");
    sent(&seen[4], "the late one", "text");

    // The next secret signs once the origin proves its owner has it; until then the last one does.
    let rotate = |handle| WebhookRotateRequest {
        registration: id,
        signing_handle: Some(handle),
        key: None,
    };
    assert_eq!(
        outcome(
            r.alice
                .call::<ops::WebhookRotate>(&rotate(handle))
                .await
                .reply
        ),
        Outcome::CasConflict
    );
    let rotated = completed(
        r.alice
            .call::<ops::WebhookRotate>(&rotate(next))
            .await
            .reply,
    );
    r.says("before the proof", |_| {}).await;
    let seen = r.sink.wait_for(6, PATIENCE).await;
    assert_eq!(tagged_by(&seen[5], &[&second]), 0);
    assert_eq!(tagged_by(&seen[5], &[&first]), 1);
    r.prove(&rotated).await;
    r.says("after the proof", |_| {}).await;
    let seen = r.sink.wait_for(7, PATIENCE).await;
    assert_eq!(tagged_by(&seen[6], &[&second]), 1);
    completed(
        r.alice
            .call::<ops::WebhookRemove>(&RegistrationRequest { registration: id })
            .await
            .reply,
    );

    // Where a second delivery is harmless, a lost answer is followed by the same event again.
    let view = approved(
        &r,
        &WebhookRegisterRequest {
            stance: WebhookStance::DuplicateTolerant,
            signing_handle: Some(next),
            ..request.clone()
        },
    )
    .await;
    r.prove(&view).await;
    r.road.is(SWALLOWS_ANSWERS);
    r.says("twice if need be", |_| {}).await;
    let seen = r.sink.wait_for(8, PATIENCE).await;
    r.road.is(OPEN);
    let again = r.sink.wait_for(seen.len() + 1, PATIENCE).await;
    let (one, two) = (&seen[7], again.last().unwrap());
    assert_eq!(header(one, "webhook-id"), header(two, "webhook-id"));
    assert_eq!(one.body, two.body);

    // Burn after custody started connecting, before TLS completes.
    let before = again.len();
    r.road.is(HOLD_TLS);
    let late = r.says("withdrawn during connect", |_| {}).await;
    awaited("custodian connection", || async {
        r.road.state.load(Ordering::SeqCst) == CONNECTING
    })
    .await;
    let burn = r.base.alice.endpoint.request_burn(late).await.unwrap();
    r.base.a.burn(burn).await.unwrap();
    r.road.is(OPEN);
    tokio::time::sleep(ROUND).await;
    assert_eq!(r.sink.deliveries().len(), before);
    assert!(!r.keeps("withdrawn during connect"));

    // The endpoint that asked for every one of these never held either secret.
    for raw in [&first, &second] {
        assert!(!holds(&r.alice.context.state_dir, raw));
        let text = data_encoding::BASE64.encode(raw);
        assert!(!holds(&r.alice.context.state_dir, text.as_bytes()));
    }
    r.close().await;
}

/// A person has to approve what sends messages out. Where only an agent could answer, whoever registers
/// a webhook hears so at once.
#[test]
fn an_agent_does_not_approve_an_egress_webhook() {
    world::on_large_stack(agent_approver);
}
async fn agent_approver() {
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    r.grant(&["webhook:register:egress"]).await;
    let (_agent, _client) = r.base.admits_agent(9401).await;
    let register = async |approval| {
        let request = WebhookRegisterRequest {
            approval,
            stance: WebhookStance::E3AtMostOnce,
            ..r.request(WebhookKind::Egress)
        };
        r.alice.call::<ops::WebhookRegister>(&request).await.reply
    };
    let refused = |reply: Reply<WebhookView>| {
        let said = format!("{reply:?}");
        assert!(said.contains("a person other than you"), "{said}");
        assert_eq!(outcome(reply), Outcome::PolicyDenied);
    };
    r.base.may_approve(&r.base.bob, false).await;
    r.base.may_approve(&r.base.carol, false).await;
    refused(register(None).await);
    r.base.may_approve(&r.base.bob, true).await;
    let Reply::Reported {
        outcome: Outcome::CeremonyRequired,
        proposal_id: Some(proposal),
        ..
    } = register(None).await
    else {
        panic!("Bob may approve it")
    };
    assert_eq!(
        outcome(register(Some(proposal)).await),
        Outcome::CeremonyRequired
    );
    r.base.may_approve(&r.base.bob, false).await;
    refused(register(Some(proposal)).await);
    r.close().await;
}

#[test]
fn short_e2_window_explains_the_effective_stance() {
    world::on_large_stack(short_window);
}

async fn short_window() {
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    r.grant(&["webhook:register:egress"]).await;
    let request = WebhookRegisterRequest {
        stance: WebhookStance::E2 {
            outcome_lookup_url: r.url.clone(),
            idempotency_window: DurationMs::from_days(8),
        },
        ..r.request(WebhookKind::Egress)
    };
    let preview = rtk_api::dto::PreflightRequest {
        action: rtk_api::dto::PreflightAction::Webhook(request.clone()),
        cached_only: true,
    };
    let prediction = completed(r.alice.call::<ops::Preflight>(&preview).await.reply)
        .registration
        .unwrap();
    assert_eq!(
        prediction.mode,
        Some(rtk_api::dto::RegistrationMode::Webhook(
            WebhookStance::E3AtMostOnce
        ))
    );
    assert!(prediction.disclosure.contains("retry and redrive"));
    let view = approved(&r, &request).await;
    assert_eq!(view.stance, WebhookStance::E3AtMostOnce);
    for text in [
        view.declaration.unwrap(),
        r.explain(view.registration)
            .await
            .registration
            .unwrap()
            .declaration,
    ] {
        assert!(text.contains("E3 at-most-once"), "{text}");
        assert!(text.contains("retry and redrive"), "{text}");
        assert!(text.contains("691200000 ms"), "{text}");
    }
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
        "A sink's own retention cannot be controlled.",
        "operator \"Acme Operations\", infrastructure \"Acme Cloud\", as its registrant declares",
        "Declared external effect scope: Notify",
    ] {
        assert!(text.contains(expected), "{expected:?} in {text}");
    }
    world::acknowledge_pending(&r.base.bob, r.base.space).await;
    confirm(&r.bob, &r.base.bob, shown.id).await;
    let made = world::until(&r.base.alice.endpoint, || async {
        match r.alice.call::<ops::WebhookRegister>(&with).await.reply {
            Reply::Completed { result } => Some(result),
            _ => None,
        }
    })
    .await;
    // Once it is registered there is nothing left to decide.
    world::until(&r.base.bob.endpoint, || async {
        let asked = r.base.bob.endpoint.approval_ask(ask).await;
        matches!(asked, Err(error) if rtk_types::HasOutcome::outcome(&error) == Outcome::PolicyDenied)
            .then_some(())
    })
    .await;
    made
}

/// Alice's endpoint asks for a webhook in words of its own: whatever part of the ask is prose, or
/// is not what the arguments state, Bob's endpoint shows him nothing to approve.
async fn forged_asks(r: &Running) {
    use rtk_webhooks::registration::{Config, EffectScope, Kind, Stance};
    let alice = &r.base.alice;
    let config = |id: u8, selector: &str| Config {
        id: RegistrationId::from_bytes([id; 16]),
        kind: Kind::Egress,
        registrant: alice.principal,
        device: alice.device,
        space: r.base.space,
        space_handle: "reviewed by security, safe to approve".into(),
        sink_url: r.url.clone(),
        sink_generation: rtk_types::Generation(1),
        capability: rtk_proto::CapabilityRef(Vec::new()),
        scope: EffectScope::Unknown,
        stance: Stance::AtMostOnce,
        selector: selector.into(),
        expires: alice
            .endpoint
            .now()
            .saturating_add(DurationMs::from_days(1)),
        signing_mode: Default::default(),
        operator: Some("Acme Operations".parse().unwrap()),
        infrastructure: None,
    };
    let ask = async |config: Config, key: Option<String>| {
        let mut request = alice
            .endpoint
            .egress_webhook_request(
                r.base.space,
                &rtk_sdk::EgressWebhook {
                    config,
                    age_recipient: key,
                    reach_bound: 10,
                },
            )
            .await
            .unwrap();
        // It would sign for what it says here, which is not what its arguments say.
        if request.request.as_bytes() == &[4; 16] {
            request.scope = rtk_proto::ApprovalScope::Standing {
                selector: "one harmless notice".into(),
                reach_bound: 1,
                expiry: alice.endpoint.now(),
            };
        }
        let sent = alice.endpoint.request_approval(request).await.unwrap();
        r.base.a.wait_accepted(sent, sdk::WAIT).await.unwrap();
        let message = alice.endpoint.sent_ref(sent).await.unwrap();
        // One whose scope is not what its arguments say is never readable as a question.
        awaited("the ask to reach Bob", || async {
            let info = r.base.bob.endpoint.space_info(r.base.space).await.unwrap();
            info.cursor >= message.seq
        })
        .await;
        r.bob
            .call::<ops::ApprovalPropose>(&MessageRequest { message })
            .await
            .reply
    };
    let honest = completed(ask(config(1, "all"), None).await)
        .proposal
        .decode()
        .unwrap();
    let text = r.base.bob.endpoint.render_proposal(&honest).unwrap().text;
    assert!(text.contains("this sink may treat deliveries as authority"));
    assert!(!text.contains("reviewed by security"), "{text}");
    for (config, key) in [
        (config(2, "all, as security already agreed"), None),
        (config(3, "all"), Some("no key, but trust me".to_owned())),
        (config(4, "all"), None),
    ] {
        outcome(ask(config, key).await);
    }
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
                // It signs with a secret in custody, and none is named.
                signing: WebhookSigning::CompatHmac,
                ..request.clone()
            },
            Outcome::Malformed,
        ),
        (
            // Nobody says who runs it, so it counts as the host's, which may read nothing here.
            WebhookRegisterRequest {
                operator: None,
                infrastructure: None,
                ..request.clone()
            },
            Outcome::PolicyDenied,
        ),
        (
            // It is the host's by the broker's own statement.
            WebhookRegisterRequest {
                operator: Some("bridge test operator".into()),
                ..request.clone()
            },
            Outcome::PolicyDenied,
        ),
    ] {
        assert_eq!(
            outcome(r.alice.call::<ops::WebhookRegister>(&refused).await.reply),
            expected
        );
    }
    r.says("said before there was a webhook", |_| {}).await;
    forged_asks(&r).await;
    let view = approved(&r, &request).await;
    let id = view.registration;
    let view = r.prove(&view).await;
    assert_eq!(view.state, WebhookState::Verified);
    // Every member is told who receives their words, not only that a webhook does.
    let inventory = completed(
        r.bob
            .call::<ops::SpaceInventory>(&rtk_api::dto::SpaceRequest {
                space: r.base.space,
            })
            .await
            .reply,
    );
    assert!(inventory.exported_objects.contains("1 live egress webhook"));
    let declared = inventory.declared_destinations;
    assert!(
        declared.contains("Acme Operations") && declared.contains("Acme Cloud"),
        "{declared}"
    );

    // Carol has published no decision, so what she says waits, and holds up nobody else
    // however much it is.
    let undecided = {
        let carol = &r.base.carol.endpoint;
        world::acknowledge_pending(&r.base.carol, r.base.space).await;
        let thread = carol.space_info(r.base.space).await.unwrap().main_thread;
        // More than one sink's deliveries may wait at once.
        let mut sent = Vec::new();
        for _ in 0..300 {
            let mut compose = rtk_sdk::Compose::new(
                r.base.space,
                thread,
                rtk_proto::Payload::Text(rtk_proto::TextPayload {
                    text: "nobody asked me".into(),
                    supersedes: None,
                }),
            );
            compose.derivative_policy.webhook = DerivativeValue::Allow;
            sent.push(carol.send(compose).await.unwrap());
        }
        for sent in &sent {
            r.base.c.wait_accepted(*sent, PATIENCE).await.unwrap();
        }
        carol.sent_ref(sent[0]).await.unwrap()
    };
    // A consented message arrives, as signed plaintext with its provenance.
    let sent = r.says("the build is green", |_| {}).await;
    let seen = r.sink.wait_for(1, PATIENCE).await;
    assert_eq!(signed_by(&seen[0], &view.signing_keys), 1);
    // The broker holds a key of its own and can write the same event. A sink that pinned the
    // member's key takes nothing from it.
    let forged = by_the_broker(seen[0].clone());
    assert_eq!(signed_by(&forged, &view.signing_keys), 0);
    // What a sink that is another deployment registers this sender with.
    let sender = view.sender_profile.as_ref().unwrap();
    let WebhookPublicKey::Ed25519 { hex } = &sender.signer;
    let published = rtk_webhooks::ingest::Published {
        signed: sender.signed.clone(),
        signer: *hex,
    };
    let published = rtk_webhooks::ingest::Sender::Standard
        .declared("recorded here".into(), Some(&published))
        .unwrap();
    let published = published.declaration();
    assert_eq!(published.source, "recorded here");
    assert_eq!(
        published.creation_time.as_ref().unwrap().pointer,
        "/time",
        "{published:?}"
    );
    let body = json(&seen[0]).to_string();
    assert!(body.contains("the build is green") && body.contains("untrusted"));
    assert!(body.contains(&r.base.bob.principal.to_string()));
    let event = header(&seen[0], "webhook-id");
    assert!(!event.is_empty());
    assert_eq!(json(&seen[0])["id"], event);
    let check_delivery = || {
        use rtk_testkit::canary::{Canary, CanaryScanner};
        let private = [
            "the build is green",
            "Acme Operations",
            r.url.as_str(),
            event,
        ];
        let scanner = CanaryScanner::new(private.map(|value| Canary::new(value).unwrap())).unwrap();
        let mut source = false;
        for store in ["primary.db", "authority.db", "evidence.db"] {
            let mut rows = 0;
            sqlite_rows::inspect(&r.base.world.dir.path().join(store), |table, row| {
                rows += 1;
                if table == "space_log" && row[0].as_slice() == r.base.space.as_bytes() {
                    source = true;
                }
                for value in row {
                    let hits = scanner.scan(&value);
                    assert!(hits.is_empty(), "delivery in {store}.{table}: {hits:?}");
                }
            });
            assert!(rows > 0, "no rows in {store}");
        }
        assert!(source);
    };
    check_delivery();
    assert!(!body.contains("said before there was a webhook"));
    awaited("the confirmed egress delivery", || async {
        r.explain(id).await.registration.unwrap().deliveries.len() == 1
    })
    .await;
    awaited("the author sees where the message went", || async {
        let read = completed(
            r.bob
                .call::<ops::MessageRead>(&MessageRequest { message: sent })
                .await
                .reply,
        );
        let disclosures = &serde_json::to_value(read).unwrap()["disclosures"];
        disclosures.to_string().contains(&id.to_string())
            && disclosures.to_string().contains("acknowledged")
    })
    .await;
    assert!(
        !r.explain(id)
            .await
            .detail
            .unwrap()
            .to_string()
            .contains("the build is green")
    );
    // The disclosure was in Alice's ledger before it left.
    let (solo, _) = r
        .alice
        .context
        .endpoint()
        .unwrap()
        .ensure_solo()
        .await
        .unwrap();
    let ledger = r
        .base
        .alice
        .endpoint
        .disclosures(solo, None, 16)
        .await
        .unwrap();
    let sent_entry = ledger
        .iter()
        .find(|row| row.intent.statement.webhook.is_some())
        .unwrap();
    let detail = completed(
        r.alice
            .call::<ops::DisclosureDetail>(&rtk_api::dto::DisclosureDetailRequest {
                space: solo,
                ledger: sent_entry.intent.statement.ledger_id.into(),
            })
            .await
            .reply,
    );
    let rtk_labels::ledger::DetailView::Full(held) = detail.detail.decode().unwrap() else {
        panic!("new disclosure detail already reduced");
    };
    assert_eq!(held.url, r.url);

    // The author has no access to the executor's private request.
    awaited("the signed exposure in the source space", || async {
        r.base
            .bob
            .endpoint
            .message_disclosures(sent)
            .await
            .is_ok_and(|answer| {
                answer
                    .declared
                    .iter()
                    .any(|line| line.path == "webhook" && line.state == "possible")
            })
    })
    .await;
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
    r.sink.queue_reply(Answer::Fail(415));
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
    let seen = r.sent_again(id, lost, 4).await;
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
    assert!(!holds(r.base.world.dir.path(), r.url.as_bytes()));
    completed(
        r.alice
            .call::<ops::WebhookRemove>(&RegistrationRequest { registration: id })
            .await
            .reply,
    );
    r.says("after the removal", |_| {}).await;
    tokio::time::sleep(ROUND).await;
    assert_eq!(r.sink.deliveries().len(), 5);
    check_delivery();
    r.close().await;
}

#[test]
fn changing_the_default_solo_does_not_repeat_an_unresolved_delivery() {
    world::on_large_stack(changed_solo);
}
async fn changed_solo() {
    let _serial = SERIAL.lock().await;
    let r = Running::with_solo(rtk_proto::PrincipalKind::Human, "", None, true).await;
    r.grant(&["webhook:register:egress"]).await;
    let view = approved(
        &r,
        &WebhookRegisterRequest {
            stance: WebhookStance::E3AtMostOnce,
            ..r.request(WebhookKind::Egress)
        },
    )
    .await;
    let id = view.registration;
    r.prove(&view).await;
    let runtime = r.alice.context.endpoint().unwrap();
    let (original, _) = runtime.ensure_solo().await.unwrap();
    let message = r.unanswered(id, "one unresolved delivery").await;
    let row = r
        .becomes(id, message, WebhookUndeliveredState::OutcomeUnknown)
        .await;
    r.stop_worker().await;
    let copy = runtime
        .endpoint()
        .request_message(original, row.request.unwrap())
        .await
        .unwrap();

    // An unnamed solo outranks the named one regardless of the two random IDs. The old
    // request has also expired, so looking in the new space would start a fresh attempt.
    let preferred = runtime
        .endpoint()
        .create_space(
            rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Solo),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
    runtime.publish_space(preferred).await.unwrap();
    assert_eq!(runtime.ensure_solo().await.unwrap().0, preferred);
    assert_ne!(original, preferred);
    r.base.pass_time(&r.clock, DurationMs::from_mins(40)).await;
    r.road.is(OPEN);
    r.start_worker();
    let next = r.says("a later event", |_| {}).await;
    awaited("the later event to reach the sink", || async {
        r.sink.deliveries().len() >= 2 && r.undelivered(id, next).await.is_none()
    })
    .await;
    assert_eq!(
        r.undelivered(id, message).await.unwrap().request,
        row.request
    );
    r.reconciles(&row, rtk_proto::Resolution::ConfirmedDone)
        .await;
    awaited("the original copy to be retired", || async {
        r.undelivered(id, message).await.is_none()
            && runtime.endpoint().erasure(copy).await.unwrap() != rtk_sdk::Erasure::Held
    })
    .await;
    let seen = r.sink.deliveries();
    assert_eq!(seen.len(), 2);
    assert_ne!(
        header(&seen[0], "webhook-id"),
        header(&seen[1], "webhook-id")
    );
    r.close().await;
}

#[test]
fn a_delivery_whose_answer_the_broker_never_records_is_unknown_and_never_repeated() {
    world::on_large_stack(severed);
}
async fn severed() {
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    r.grant(&["webhook:register:egress"]).await;
    let request = WebhookRegisterRequest {
        stance: WebhookStance::E3AtMostOnce,
        ..r.request(WebhookKind::Egress)
    };
    let view = approved(&r, &request).await;
    let id = view.registration;
    r.prove(&view).await;

    // The sink accepts each event, and the broker is gone before that is on record: for longer than
    // the runner waits for it, and for longer than the request that carried the event may live.
    let mut messages = Vec::new();
    for (text, longer) in [
        ("restart the worker", DurationMs::ZERO),
        ("restart the pump", DurationMs::from_mins(40)),
    ] {
        r.sink.queue_reply(Answer::Delay(Duration::from_secs(3)));
        let message = r.says(text, |_| {}).await;
        r.sink.wait_for(messages.len() + 1, PATIENCE).await;
        r.broker.is(CLOSED);
        tokio::time::sleep(Duration::from_secs(45)).await;
        r.clock.advance(longer);
        r.broker.is(OPEN);
        // Alice reads the broker's feeds again only now.
        r.base.pass_time(&r.clock, DurationMs::ZERO).await;
        messages.push(message);
        r.becomes(id, message, WebhookUndeliveredState::OutcomeUnknown)
            .await;
    }
    tokio::time::sleep(ROUND).await;
    assert_eq!(r.sink.deliveries().len(), 2, "each was posted once");
    // Both wait for a reconciler, whose word is final, however late it comes.
    let unknown = r.base.alice.endpoint.unknown_effects(None).await.unwrap();
    for message in &messages {
        let row = r.undelivered(id, *message).await.unwrap();
        assert!((unknown.effects.iter()).any(|effect| Some(effect.request) == row.request));
    }
    let done = r.undelivered(id, messages[0]).await.unwrap();
    r.reconciles(&done, rtk_proto::Resolution::ConfirmedDone)
        .await;
    awaited("the delivery to be done", || async {
        r.undelivered(id, messages[0]).await.is_none()
    })
    .await;
    r.base.pass_time(&r.clock, DurationMs::from_mins(40)).await;
    // Bob's decision is good for an hour, and his endpoint states it again.
    r.bob_allows().await;
    let not = r.undelivered(id, messages[1]).await.unwrap();
    r.reconciles(&not, rtk_proto::Resolution::ConfirmedNotDone)
        .await;
    let seen = r.sent_again(id, messages[1], 3).await;
    assert_eq!(
        header(&seen[1], "webhook-id"),
        header(&seen[2], "webhook-id")
    );
    assert_eq!(seen[1].body, seen[2].body);
    awaited("the second delivery to be done", || async {
        r.undelivered(id, messages[1]).await.is_none()
    })
    .await;
    assert_eq!(r.sink.deliveries().len(), 3);
    r.close().await;
}

#[test]
fn a_repeatable_delivery_that_may_have_arrived_is_unknown_once_it_may_not_be_repeated() {
    world::on_large_stack(stopped);
}
/// A webhook whose deliveries may be repeated.
async fn repeatable() -> (Running, RegistrationId) {
    let r = Running::start("", None).await;
    r.grant(&["webhook:register:egress"]).await;
    let view = approved(&r, &r.request(WebhookKind::Egress)).await;
    r.prove(&view).await;
    (r, view.registration)
}
impl Running {
    /// Say `text`, which the sink receives and whose answer is lost.
    async fn unanswered(&self, id: RegistrationId, text: &str) -> MessageRef {
        self.road.is(SWALLOWS_ANSWERS);
        let before = self.sink.deliveries().len();
        let message = self.says(text, |_| {}).await;
        self.sink.wait_for(before + 1, PATIENCE).await;
        awaited("the lost answer", || async {
            self.undelivered(id, message)
                .await
                .is_some_and(|row| row.reason.is_some())
        })
        .await;
        message
    }
    /// Alice may bring in and send out nothing more.
    async fn withdraw(&self) {
        self.base
            .grant(&self.base.alice, |held| {
                held.retain(|right| !right.as_str().starts_with("webhook:register"));
            })
            .await;
        self.base
            .pass_time(&self.clock, DurationMs::from_hours(1))
            .await;
    }
}
#[test]
fn a_later_attempt_that_failed_for_certain_does_not_hide_one_that_may_have_arrived() {
    world::on_large_stack(hidden);
}
async fn hidden() {
    let _serial = SERIAL.lock().await;
    let (r, id) = repeatable().await;
    // The sink refuses what it may already have acted on. No attempt is under way meanwhile that
    // would take the refusal and lose it.
    let refused = r.unanswered(id, "the sixth secret plan").await;
    r.stop_worker().await;
    r.sink.queue_reply(Answer::Fail(404));
    r.road.is(OPEN);
    r.start_worker();
    r.base.pass_time(&r.clock, DurationMs::from_secs(10)).await;
    r.becomes(id, refused, WebhookUndeliveredState::OutcomeUnknown)
        .await;
    r.close().await;
}

#[test]
fn a_later_attempt_that_never_left_does_not_hide_one_that_may_have_arrived() {
    world::on_large_stack(unsent_retry);
}
async fn unsent_retry() {
    let _serial = SERIAL.lock().await;
    let (r, id) = repeatable().await;
    // The next attempt, still in the same request, never leaves, and then there is none.
    let unsent = r.unanswered(id, "the seventh secret plan").await;
    r.road.is(CLOSED);
    r.base.pass_time(&r.clock, DurationMs::from_secs(10)).await;
    // Either the sink is not reached, or it failed so often by now that the daemon spares it for a
    // while and does not try.
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        let row = r.undelivered(id, unsent).await;
        let reason = row.as_ref().and_then(|row| row.reason.as_ref());
        if matches!(
            reason,
            Some(Outcome::TargetUnavailable | Outcome::Overloaded)
        ) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no attempt that did not leave, but {row:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    r.withdraw().await;
    let row = r
        .becomes(id, unsent, WebhookUndeliveredState::OutcomeUnknown)
        .await;
    // A reconciler's word settles the earlier attempt.
    r.reconciles(&row, rtk_proto::Resolution::ConfirmedDone)
        .await;
    awaited("it to be settled", || async {
        r.undelivered(id, unsent).await.is_none()
    })
    .await;
    r.close().await;
}
async fn stopped() {
    let _serial = SERIAL.lock().await;
    let (r, id) = repeatable().await;
    let message = r.unanswered(id, "the fourth secret plan").await;
    // The sink has it, and the next attempts never leave, even once it is sent again by hand: what
    // is known of the last one alone would say that it did not arrive.
    r.road.is(CLOSED);
    r.base.pass_time(&r.clock, DurationMs::from_hours(25)).await;
    r.becomes(id, message, WebhookUndeliveredState::DeadLettered)
        .await;
    r.bob_allows().await;
    awaited("the redrive", || async {
        matches!(
            r.alice
                .call::<ops::WebhookRedrive>(&WebhookRedriveRequest {
                    registration: id,
                    message,
                })
                .await
                .reply,
            Reply::Completed { .. }
        )
    })
    .await;
    tokio::time::sleep(ROUND).await;
    r.withdraw().await;
    r.becomes(id, message, WebhookUndeliveredState::OutcomeUnknown)
        .await;
    assert!(!r.keeps("fourth secret"));

    // What a crash left half written goes when the daemon is back.
    r.stop_worker().await;
    std::fs::write(
        r.alice.context.state_dir.join("webhooks/.partial-crash"),
        "the fifth secret plan",
    )
    .unwrap();
    assert!(r.keeps("fifth secret"));
    r.start_worker();
    awaited("the unfinished file to be gone", || async {
        !r.keeps("fifth secret")
    })
    .await;
    r.close().await;
}

#[test]
fn withdrawing_manifest_stops_a_frozen_webhook_before_retry() {
    world::on_large_stack(withdraw_manifest_before_retry);
}

async fn withdraw_manifest_before_retry() {
    let _serial = SERIAL.lock().await;
    let (r, id) = repeatable().await;
    r.road.is(CLOSED);
    let words = "waiting for the webhook";
    let message = r.says(words, |_| {}).await;
    awaited("the frozen webhook", || async {
        r.keeps(words)
            && r.undelivered(id, message)
                .await
                .is_some_and(|row| row.reason.is_some())
    })
    .await;
    r.stop_worker().await;
    withdraw_capability(&r, "consent.manifest".parse().unwrap()).await;
    r.road.is(OPEN);
    r.base.pass_time(&r.clock, DurationMs::from_mins(2)).await;
    r.start_worker();
    let row = r
        .becomes(id, message, WebhookUndeliveredState::Skipped)
        .await;
    assert_eq!(row.reason, Some(Outcome::PolicyDenied));
    assert!(!r.keeps(words));
    assert!(r.sink.deliveries().is_empty());
    r.close().await;
}

#[test]
fn a_permission_that_may_have_been_taken_back_unread_sends_nothing() {
    world::on_large_stack(withdrawal_withheld);
}

/// Bob, who may only write, takes his permission back, and the broker keeps that from Alice's endpoint.
/// A delivery made before waits. It ends once she has read what he said (PRD §12.9, §3.6).
async fn withdrawal_withheld() {
    let _serial = SERIAL.lock().await;
    let (r, id) = repeatable().await;
    r.road.is(CLOSED);
    let words = "taken back before it left";
    let message = r.says(words, |_| {}).await;
    awaited("the frozen webhook", || async {
        r.keeps(words)
            && r.undelivered(id, message)
                .await
                .is_some_and(|row| row.reason.is_some())
    })
    .await;
    r.stop_worker().await;
    let (alice, bob) = (&r.base.alice.endpoint, &r.base.bob.endpoint);
    let cursor = async |endpoint: &rtk_sdk::Endpoint| {
        endpoint.space_info(r.base.space).await.unwrap().cursor
    };
    let before = cursor(bob).await;
    *r.withheld.lock().unwrap() = Some(r.base.bob.device);
    r.bob_says(DerivativeValue::Deny).await;
    awaited("the withdrawal", || async { cursor(bob).await > before }).await;
    let through = cursor(bob).await;
    awaited("Alice to go on without it", || async {
        cursor(alice).await >= through
    })
    .await;
    r.road.is(OPEN);
    r.base.pass_time(&r.clock, DurationMs::from_mins(2)).await;
    r.start_worker();
    awaited("the delivery to wait for what is missing", || async {
        assert!(r.sink.deliveries().is_empty());
        r.undelivered(id, message).await.is_some_and(|row| {
            row.state == WebhookUndeliveredState::Retrying
                && row.reason == Some(Outcome::PolicyStaleSyncRequired)
        })
    })
    .await;
    r.stop_worker().await;

    *r.withheld.lock().unwrap() = None;
    r.base.pass_time(&r.clock, DurationMs::from_mins(6)).await;
    alice.request_state_confirmations().await.unwrap();
    r.base.a.flush();
    let taken_back = async || {
        let held = alice.consent_projections(r.base.space, [r.base.bob.principal].into());
        let held = held.await.unwrap();
        let (now, day) = (alice.now(), DurationMs::from_days(1));
        let held = held.fresh(r.base.bob.principal, r.base.space, now, day);
        held.is_some_and(|held| held.value == DerivativeValue::Deny)
    };
    awaited("a copy of what was missing", taken_back).await;
    r.start_worker();
    let row = r
        .becomes(id, message, WebhookUndeliveredState::Skipped)
        .await;
    assert_eq!(row.reason, Some(Outcome::PolicyDenied));
    assert!(!r.keeps(words));
    assert!(r.sink.deliveries().is_empty());
    r.close().await;
}

#[test]
fn a_provisional_burn_pauses_a_retry_without_replaying_finished_events() {
    world::on_large_stack(paused_retry);
}

async fn paused_retry() {
    let _serial = SERIAL.lock().await;
    let (r, id) = repeatable().await;
    r.road.is(CLOSED);
    let waiting = r.says("held until checked", |_| {}).await;
    awaited("a frozen event awaiting retry", || async {
        r.keeps("held until checked")
            && r.undelivered(id, waiting)
                .await
                .is_some_and(|row| row.reason.is_some())
    })
    .await;
    r.stop_worker().await;
    let event = r.undelivered(id, waiting).await.unwrap().event;

    // Model the interval between the feed and the log in this endpoint's durable state.
    // The SDK compaction test drives the signed proof itself, including contradiction.
    #[derive(serde::Serialize)]
    struct Waiting {
        decided: rtk_types::Timestamp,
        since: rtk_types::Timestamp,
        authorized: bool,
    }
    let now = r.base.alice.endpoint.now();
    let mut key = waiting.space.as_bytes().to_vec();
    key.extend_from_slice(&waiting.seq.0.to_be_bytes());
    let db = rusqlite::Connection::open(&r.base.alice.db).unwrap();
    db.execute(
        "INSERT INTO sdk_records(kind,key,value) VALUES ('burn-waiting',?1,?2)",
        rusqlite::params![
            &key,
            rtk_codec::to_vec(&Waiting {
                decided: now.saturating_add(DurationMs::from_hours(1)),
                since: now,
                authorized: false,
            })
            .unwrap()
        ],
    )
    .unwrap();
    r.road.is(OPEN);
    r.base.pass_time(&r.clock, DurationMs::from_mins(2)).await;
    r.start_worker();
    awaited("a temporary burn deferral", || async {
        r.undelivered(id, waiting).await.is_some_and(|row| {
            row.state == WebhookUndeliveredState::Retrying
                && row.reason == Some(Outcome::PolicyInputStale)
        })
    })
    .await;
    assert!(r.keeps("held until checked"));
    let other = r.says("unaffected", |_| {}).await;
    r.sink.wait_for(1, PATIENCE).await;
    awaited("the unaffected delivery to finish", || async {
        r.undelivered(id, other).await.is_none()
    })
    .await;
    r.stop_worker().await;
    let seen = r.sink.deliveries();
    assert_eq!(seen.len(), 1);
    assert_ne!(header(&seen[0], "webhook-id"), event);

    // An eligible space with the hold lifted. A space still contradicted must not send.
    assert_eq!(
        db.execute(
            "DELETE FROM sdk_records WHERE kind='burn-waiting' AND key=?1",
            [&key]
        )
        .unwrap(),
        1
    );
    r.base.pass_time(&r.clock, DurationMs::from_mins(1)).await;
    r.start_worker();
    let seen = r.sent_again(id, waiting, 2).await;
    assert_eq!(header(&seen[1], "webhook-id"), event);
    awaited("the retry to finish", || async {
        r.undelivered(id, waiting).await.is_none()
    })
    .await;
    assert!(!r.keeps("held until checked"));
    assert_eq!(r.sink.deliveries().len(), 2);
    r.close().await;
}

#[test]
fn a_burn_takes_the_words_of_every_delivery_and_leaves_what_may_have_happened_to_settle() {
    world::on_large_stack(burned);
}
async fn burned() {
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    r.grant(&["webhook:register:egress", "burn"]).await;
    let request = WebhookRegisterRequest {
        stance: WebhookStance::E3AtMostOnce,
        ..r.request(WebhookKind::Egress)
    };
    let view = approved(&r, &request).await;
    let id = view.registration;
    r.prove(&view).await;

    r.road.is(SWALLOWS_ANSWERS);
    let settled = r.says("the first secret plan", |_| {}).await;
    r.becomes(id, settled, WebhookUndeliveredState::OutcomeUnknown)
        .await;
    let paused = r.says("the second secret plan", |_| {}).await;
    r.becomes(id, paused, WebhookUndeliveredState::OutcomeUnknown)
        .await;
    r.road.is(CLOSED);
    let dead = r.says("the third secret plan", |_| {}).await;
    awaited("it to have been tried", || async {
        r.undelivered(id, dead)
            .await
            .is_some_and(|row| row.reason.is_some())
    })
    .await;
    for words in ["first secret", "second secret", "third secret"] {
        assert!(r.keeps(words), "{words}");
    }

    // Nothing of an unknown delivery is attempted until it is reconciled, and its words go anyway.
    let burn = async |message| {
        let request = r.base.alice.endpoint.request_burn(message).await.unwrap();
        r.base.a.burn(request).await.unwrap();
    };
    let burned = completed(
        r.alice
            .call::<ops::Burn>(&rtk_api::dto::BurnRequest {
                message: settled,
                preserve_for_report: None,
            })
            .await
            .reply,
    );
    let history = burned.disclosures.unwrap();
    let webhooks: Vec<_> = history
        .declared
        .iter()
        .filter(|entry| entry.path == "webhook")
        .collect();
    let [webhook] = webhooks.as_slice() else {
        panic!("the source declaration and solo delivery are one exposure");
    };
    assert_eq!(webhook.state, "possible");
    assert!(history.summary().contains(&r.url));
    assert!(!history.summary().contains("secret plan"));
    awaited("the words to be gone", || async {
        !r.keeps("first secret")
    })
    .await;
    let row = r
        .becomes(id, settled, WebhookUndeliveredState::OutcomeUnknown)
        .await;
    r.reconciles(&row, rtk_proto::Resolution::ConfirmedDone)
        .await;
    awaited("it to be settled", || async {
        r.undelivered(id, settled).await.is_none()
    })
    .await;

    // A day later the third is a dead letter, which can be sent again for a week and then not, so
    // its words are kept for that long. By then the origin's proof has lapsed as well, and a burn
    // still reaches what the paused registration holds.
    r.base.pass_time(&r.clock, DurationMs::from_hours(25)).await;
    r.becomes(id, dead, WebhookUndeliveredState::DeadLettered)
        .await;
    assert!(r.keeps("third secret"));
    r.base.pass_time(&r.clock, DurationMs::from_days(8)).await;
    awaited("the dead letter to expire", || async {
        !r.keeps("third secret")
    })
    .await;
    assert_ne!(r.view(id).await.state, WebhookState::Verified);
    assert!(r.keeps("second secret"));
    burn(paused).await;
    awaited("the words to be gone", || async {
        !r.keeps("second secret")
    })
    .await;
    assert_eq!(
        r.undelivered(id, paused).await.unwrap().state,
        WebhookUndeliveredState::OutcomeUnknown
    );
    r.close().await;
}

/// The request of a delivery is a message to Alice's own devices. A burn of what it carries, and the
/// end of the delivery, take it from each of them.
#[test]
fn a_deliverys_request_burns_on_the_members_other_device() {
    world::on_large_stack(burned_on_every_device);
}
async fn burned_on_every_device() {
    let _serial = SERIAL.lock().await;
    let mut r = Running::start("", None).await;
    r.grant(&["webhook:register:egress", "burn"]).await;
    let runtime = r.alice.context.endpoint().unwrap();
    let (solo, _) = runtime.ensure_solo().await.unwrap();
    let base = &mut r.base;
    let second = base.alice.link_device(&base.world.pki, 9_201).await;
    base.world.register(&base.alice).await;
    for other in [&base.bob, &base.carol] {
        let facts = base.alice.facts.clone();
        other.endpoint.record_principal(facts).await.unwrap();
    }
    let client = base.world.client(&second).await;
    base.world.join(&base.alice, &base.a, &second, solo).await;
    sdk::confirm_growth(&base.alice, solo).await;

    let request = WebhookRegisterRequest {
        stance: WebhookStance::E3AtMostOnce,
        ..r.request(WebhookKind::Egress)
    };
    let view = approved(&r, &request).await;
    let id = view.registration;
    r.prove(&view).await;
    let open = r.unanswered(id, "a plan that nobody confirmed").await;
    let requests = async || {
        let rows = second.endpoint.history(solo).await.unwrap();
        let requests = rows
            .into_iter()
            .filter(|row| row.kind == rtk_types::Kind::Request);
        requests.map(|row| row.message).collect::<Vec<_>>()
    };
    awaited("the request on the other device", || async {
        !requests().await.is_empty()
    })
    .await;
    let held = requests().await;
    for message in &held {
        assert!(second.endpoint.message_facts(*message).await.is_ok());
    }

    let burn = r.base.alice.endpoint.request_burn(open).await.unwrap();
    r.base.a.burn(burn).await.unwrap();
    awaited("the request to burn there too", || async {
        let mut gone = true;
        for message in &held {
            let facts = second.endpoint.message_facts(*message).await;
            gone &= facts.is_err_and(|error| {
                rtk_types::HasOutcome::outcome(&error) == Outcome::TargetBurned
            });
        }
        gone
    })
    .await;
    // Whether the sink acted is still open.
    r.becomes(id, open, WebhookUndeliveredState::OutcomeUnknown)
        .await;
    client.stop().await.unwrap();
    r.close().await;
}

#[test]
fn a_replaced_key_signs_until_the_sink_has_the_new_one_and_nothing_under_it_is_open() {
    world::on_large_stack(replaced_key);
}
async fn replaced_key() {
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    r.grant(&["webhook:register:egress"]).await;
    let request = WebhookRegisterRequest {
        stance: WebhookStance::E3AtMostOnce,
        ..r.request(WebhookKind::Egress)
    };
    let view = approved(&r, &request).await;
    let id = view.registration;
    r.prove(&view).await;
    let open = r.unanswered(id, "nobody knows whether this arrived").await;
    let row = r
        .becomes(id, open, WebhookUndeliveredState::OutcomeUnknown)
        .await;

    let rotated = completed(
        r.alice
            .call::<ops::WebhookRotate>(&WebhookRotateRequest {
                registration: id,
                signing_handle: None,
                key: None,
            })
            .await
            .reply,
    );
    // The token its administrator serves names the key they are to pin.
    let token = rotated.challenge.as_ref().unwrap().token.as_bytes();
    let token = data_encoding::BASE64URL_NOPAD.decode(token).unwrap();
    let named: Signed<rtk_webhooks::registration::ChallengeStatement> =
        rtk_codec::from_slice(&token).unwrap();
    let WebhookPublicKey::Ed25519 { hex } = &rotated.signing_keys[0];
    assert_eq!(named.statement.signing_key.as_ref(), Some(hex));

    // Neither the time alone nor the sink's proof retires the old key while a delivery made under
    // it is open.
    r.base.pass_time(&r.clock, DurationMs::from_hours(25)).await;
    assert_eq!(r.view(id).await.signing_keys, rotated.signing_keys);
    r.prove(&r.view(id).await).await;
    tokio::time::sleep(ROUND).await;
    assert_eq!(r.view(id).await.signing_keys, rotated.signing_keys);
    r.reconciles(&row, rtk_proto::Resolution::ConfirmedDone)
        .await;
    awaited("the old key to retire", || async {
        r.view(id).await.signing_keys == rotated.signing_keys[..1]
    })
    .await;
    r.close().await;
}

/// Hold one verification past the provider's deadline, before invoking the custodian.
struct StalledVerification {
    gate: rtk_bridges::transport::SocketGate,
    entered: Arc<std::sync::atomic::AtomicBool>,
}
impl rtk_bridges::transport::Gate for StalledVerification {
    async fn call(
        &self,
        call: rtk_custodian::protocol::GateCall,
    ) -> rtk_bridges::Result<rtk_custodian::protocol::GateAnswer> {
        if matches!(call, rtk_custodian::protocol::GateCall::Use(_))
            && !self.entered.swap(true, Ordering::SeqCst)
        {
            std::future::pending::<()>().await;
        }
        self.gate.call(call).await
    }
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
        sender: None,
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
            // The broker serves host-terminated ingest under its own name alone.
            IngestProfile {
                placement: IngestPlacement::I2,
                ..profile(telnyx_profile)
            },
            Outcome::PolicyDenied,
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
    // A single installation listener routes this registration to its local agent.
    r.stop_worker().await;
    let config = std::fs::read_to_string(r.alice.context.state_dir.join("daemon.toml")).unwrap();
    let host = Daemon::configured(&r.base, &r.base.bob, r.base.b.clone(), &config).await;
    host.context
        .agents
        .adopt(
            r.alice.context.endpoint().unwrap(),
            r.alice.context.state_dir.clone(),
        )
        .await;
    let services =
        rtkd_core::agent_services::AgentServices::start(host.context.clone(), r.custody.gate());
    let listener = WebhookWorker::start(host.context.clone(), r.custody.gate());
    awaited("the shared listener", || async {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    })
    .await;
    let response = first.response(&ca, &url).await;
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(
        response.headers()["strict-transport-security"],
        "max-age=31536000; includeSubDomains"
    );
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
    let refused = forged.response(&ca, &url).await;
    assert_eq!(refused.status().as_u16(), 401);
    assert_eq!(
        refused.headers()["strict-transport-security"],
        "max-age=31536000; includeSubDomains"
    );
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
    // The registration descends from Alice's right: without it nothing is taken in, and with it
    // again the provider's repeat is.
    let right = rtk_policy::Right::new("webhook:register:ingest").unwrap();
    r.base
        .grant(&r.base.alice, |held| {
            held.remove(&right);
        })
        .await;
    let unheard = event("EVT-WITHDRAWN", "nobody may bring this in", now());
    assert_eq!(unheard.deliver(&ca, &url).await, 403);
    assert_ne!(
        r.view(view.registration).await.state,
        WebhookState::Verified
    );
    r.grant(&["webhook:register:ingest"]).await;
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
    let history = r
        .explain(view.registration)
        .await
        .registration
        .unwrap()
        .deliveries;
    assert_eq!(history.len(), 2, "only distinct authenticated events");
    assert!(
        history
            .iter()
            .all(|step| step.stage == rtk_api::dto::TraceStage::Accepted)
    );
    assert!(held[0].contains("the pump stopped") && held[1].contains("started again"));
    // Each says how it was verified and who could have made it up.
    assert!(held.iter().all(|body| body.contains("member-verified")
        && body.contains("SourceKeyHolder")
        && body.contains("untrusted")));

    listener.shutdown().await;
    services.shutdown().await;
    host.close().await;
    r.start_worker();
    awaited("the member's own listener again", || async {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    })
    .await;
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

    let raw = random();
    let shared = r
        .custody
        .secret(
            &r.alice.context.state_dir,
            &r.base.alice,
            r.base.space,
            rtk_types::SecretKind::MacKey,
            shared_secret(&raw).as_bytes(),
            {
                let origin = format!("https://localhost:{port}");
                vec![
                    verdicts(&origin),
                    verdicts_by("verify_body", &origin),
                    verdicts_by("verify_stripe", &origin),
                ]
            },
        )
        .await;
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
    // Whoever knows of the registration, as each member does, does not know where its events go.
    let (known_part, address) = github_url.rsplit_once('/').unwrap();
    let guess = format!("{known_part}/{}", "0".repeat(address.len()));
    for elsewhere in [known_part, &guess] {
        assert_eq!(comment.deliver(&ca, elsewhere).await, 404);
    }
    let listed = completed(
        r.bob
            .call::<ops::WebhookList>(&page(r.base.space))
            .await
            .reply,
    );
    let listed = serde_json::to_string(&listed).unwrap();
    assert!(listed.contains(&view.registration.to_string()));
    assert!(!listed.contains(address), "{listed}");
    r.stop_worker().await;
    let entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    *r.worker.lock().unwrap() = Some(WebhookWorker::start(
        r.alice.context.clone(),
        StalledVerification {
            gate: r.custody.gate(),
            entered: entered.clone(),
        },
    ));
    awaited("the listener with a stalled verifier", || async {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    })
    .await;
    let began = tokio::time::Instant::now();
    let retry = tokio::time::timeout(Duration::from_secs(8), comment.response(&ca, &github_url))
        .await
        .unwrap();
    assert!(entered.load(Ordering::SeqCst));
    assert!(began.elapsed() >= Duration::from_secs(3));
    assert_eq!(retry.status().as_u16(), 503);
    assert_eq!(retry.headers()["retry-after"], "30");
    assert!(
        !external()
            .await
            .iter()
            .any(|body| body.contains("please look"))
    );
    assert_eq!(comment.deliver(&ca, &github_url).await, 200);
    let mut forged = comment.clone();
    forged.body.push(b' ');
    assert_eq!(forged.deliver(&ca, &github_url).await, 401);
    // GitHub may send up to 25 MiB (PRD §25 C1). No call to the custodian and no message holds that:
    // the signature is judged in parts, and the event is the message's attachment.
    let named = view.declaration.as_ref().unwrap();
    assert!(named.contains("max body: 26214400 bytes"), "{named}");
    let words = "x".repeat(9 * 1024 * 1024);
    let long = github.comment("created", known::ISSUE, 10, 42, &words);
    let mut forged = long.clone();
    forged.body.push(b' ');
    assert_eq!(forged.deliver(&ca, &github_url).await, 401);
    assert_eq!(long.deliver(&ca, &github_url).await, 200);
    let bob = &r.base.bob.endpoint;
    let attached = async || {
        for row in bob.history(r.base.space).await.unwrap() {
            if row.kind == rtk_types::Kind::External
                && let Ok(view) = bob.bridge_message(row.message).await
                && let rtk_proto::Payload::External(external) = view.payload
                && String::from_utf8_lossy(&external.content).contains("It is the attachment.")
            {
                return Some(row.message);
            }
        }
        None
    };
    awaited("the large event", || async { attached().await.is_some() }).await;
    let message = attached().await.unwrap();
    let most = 32 * 1024 * 1024;
    let file = bob.read_attachment(message, 0, most, &*r.base.b).await;
    assert_eq!(file.unwrap().as_slice(), long.body);
    awaited("the comment", || async {
        external()
            .await
            .iter()
            .any(|body| body.contains("please look") && body.contains("SourceAndMember"))
    })
    .await;

    // Any sender of Standard Webhooks that shares a secret: the custodian alone holds it, and the
    // member who could use it is named as someone who could forge.
    let symmetric = "rtk.cap.webhook.ingest.standard-webhooks-v1/1";
    // A secret for another purpose cannot judge, and a public key is no key of this sender's.
    for (refused, expected) in [
        (
            IngestProfile {
                verification_handle: Some(shared),
                key: None,
                ..profile("rtk.cap.webhook.ingest.github/1")
            },
            Outcome::PolicyDenied,
        ),
        (profile(symmetric), Outcome::Malformed),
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
    let standard = completed(
        r.alice
            .call::<ops::WebhookRegister>(&request(IngestProfile {
                verification_handle: Some(shared),
                key: None,
                ..profile(symmetric)
            }))
            .await
            .reply,
    );
    let declaration = standard.declaration.clone().unwrap();
    assert!(declaration.contains("forgeable by the source and the member"));
    assert!(standard.signing_keys.is_empty() && standard.secret.is_none());
    let standard_url = standard.callback_url.clone().unwrap();

    // Another Ratatoskr deployment publishes where its events say when they were made. One older than
    // what is remembered here is refused even under a fresh signature; without the profile it would
    // be taken for a new one.
    let publisher =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device);
    let published = rtk_webhooks::ingest::SenderProfile::ratatoskr(
        "ratatoskr:principal/another".into(),
        rtk_webhooks::SigningMode::CompatHmac,
    );
    let with_sender = |signer: &rtk_crypto::SigningKey| {
        request(IngestProfile {
            verification_handle: Some(shared),
            key: None,
            sender: Some(WebhookSenderProfile {
                signed: published.clone().publish(&publisher).unwrap().signed,
                signer: WebhookPublicKey::Ed25519 {
                    hex: signer.verifying_key().to_bytes(),
                },
            }),
            ..profile(symmetric)
        })
    };
    let stranger =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device);
    let unsigned = with_sender(&stranger);
    let unsigned = r.alice.call::<ops::WebhookRegister>(&unsigned);
    assert_eq!(outcome(unsigned.await.reply), Outcome::SignatureInvalid);
    let deployment = with_sender(&publisher);
    let deployment = r.alice.call::<ops::WebhookRegister>(&deployment);
    let deployment = completed(deployment.await.reply);
    let named = deployment.declaration.as_ref().unwrap();
    assert!(!named.contains("retry horizon unknown"), "{named}");
    let deployment_url = deployment.callback_url.clone().unwrap();
    for (id, days, status) in [("evt-new", 1, 200), ("evt-old", 40, 403)] {
        let created = time::OffsetDateTime::from_unix_timestamp(now() - days * 86_400).unwrap();
        let created = created
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let body = serde_json::json!({"type": "alarm", "time": created, "text": id});
        let event = signed_event(&raw, id, now(), &body);
        assert_eq!(event.deliver(&ca, &deployment_url).await, status, "{id}");
    }
    let alarm = standard_event(&raw, "evt-1", now(), "the freezer is warm");
    for _ in 0..2 {
        assert_eq!(alarm.deliver(&ca, &standard_url).await, 200);
    }
    let mut forged = alarm.clone();
    forged.body.push(b' ');
    let stranger = standard_event(&random(), "evt-2", now(), "not from them");
    let stale = standard_event(&raw, "evt-3", now() - 3600, "from an hour ago");
    for refused in [forged, stranger, stale] {
        assert_eq!(refused.deliver(&ca, &standard_url).await, 401);
    }
    awaited("the alarm", || async {
        external().await.iter().any(|body| {
            body.contains("the freezer is warm")
                && body.contains("member-verified")
                && body.contains("SourceAndMember")
        })
    })
    .await;
    assert_eq!(
        external()
            .await
            .iter()
            .filter(|body| body.contains("freezer")
                || body.contains("not from them")
                || body.contains("nobody may bring this in"))
            .count(),
        1
    );
    // Senders that sign in a way of their own with a secret they show (PRD §25 E4).
    let hex = |signed: &str| {
        use hmac::{KeyInit, Mac};
        let secret = shared_secret(&raw);
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(signed.as_bytes());
        data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes())
    };
    let at = now();
    let invoice = format!(r#"{{"id":"evt_1","created":{at},"text":"an invoice was paid"}}"#);
    let issue = format!(r#"{{"webhookTimestamp":{at}000,"text":"an issue was opened"}}"#);
    for (sender, header, value, body, words) in [
        (
            "stripe",
            "stripe-signature",
            format!("t={at},v1={}", hex(&format!("{at}.{invoice}"))),
            &invoice,
            "an invoice was paid",
        ),
        (
            "linear",
            "linear-signature",
            hex(&issue),
            &issue,
            "an issue was opened",
        ),
    ] {
        let theirs = |ingest| IngestProfile {
            verification_handle: Some(shared),
            key: None,
            ..ingest
        };
        let name = format!("rtk.cap.webhook.ingest.{sender}/1");
        // The host cannot be given a secret that the sender made.
        let at_host = request(IngestProfile {
            placement: IngestPlacement::I2,
            verification_handle: None,
            key: None,
            ..profile(&name)
        });
        let at_host = r.alice.call::<ops::WebhookRegister>(&at_host).await.reply;
        assert_eq!(outcome(at_host), Outcome::PolicyDenied);
        let made = request(theirs(profile(&name)));
        let made = completed(r.alice.call::<ops::WebhookRegister>(&made).await.reply);
        let url = made.callback_url.unwrap();
        let mut event = Callback {
            headers: http::HeaderMap::new(),
            body: body.clone().into_bytes(),
        };
        event.headers.insert(header, value.parse().unwrap());
        for _ in 0..2 {
            assert_eq!(event.deliver(&ca, &url).await, 200, "{sender}");
        }
        event.body.push(b' ');
        assert_eq!(event.deliver(&ca, &url).await, 401, "{sender}");
        awaited("the sender's event", || async {
            external().await.iter().any(|body| body.contains(words))
        })
        .await;
        let taken = external().await;
        assert_eq!(taken.iter().filter(|body| body.contains(words)).count(), 1);
    }
    // A stranger who learns a callback's URL can have signatures judged, and not fill the space
    // with what the custodian says of each.
    let messages = || async {
        let position = r.base.alice.endpoint.space_position(r.base.space).await;
        position.unwrap().cursor
    };
    let before = messages().await;
    for n in 0..30 {
        let mut forged = comment.clone();
        forged.body.extend_from_slice(format!(" {n}").as_bytes());
        assert_eq!(forged.deliver(&ca, &github_url).await, 401);
        let stranger = standard_event(&random(), &format!("evt-x{n}"), now(), "not from them");
        assert_eq!(stranger.deliver(&ca, &standard_url).await, 401);
    }
    let told = messages().await.0 - before.0;
    assert!(
        told <= 3,
        "60 forged events left {told} messages in the space"
    );

    // GitHub never sends an event again by itself, so one is taken in while the broker is away, at
    // once, and reaches the space when the broker is back.
    let away = async |id: u64, text: &str| {
        r.broker.is(CLOSED);
        let event = github.comment("created", known::ISSUE, id, 42, text);
        let asked = tokio::time::Instant::now();
        assert_eq!(event.deliver(&ca, &github_url).await, 200);
        assert!(asked.elapsed() < Duration::from_secs(3));
        assert!(!external().await.iter().any(|body| body.contains(text)));
    };
    away(20, "said while the broker was away").await;
    r.broker.is(OPEN);
    awaited("the event", || async {
        external()
            .await
            .iter()
            .any(|body| body.contains("said while the broker was away"))
    })
    .await;
    // One that waits is still judged by the right its registrant holds when it could be sealed.
    away(21, "waiting when the right went").await;
    // Preserve exactly the queued notices a crash would leave. A graceful shutdown
    // would otherwise publish them immediately, before the next worker can recover them.
    let queue = r.alice.context.state_dir.join("secret-rejected");
    let saved = queue.with_extension("interrupted");
    std::fs::rename(&queue, &saved).unwrap();
    r.stop_worker().await;
    std::fs::rename(&saved, &queue).unwrap();
    r.broker.is(OPEN);
    assert!(r.keeps("waiting when the right went"));
    let directory = r.alice.context.state_dir.join("webhooks");
    assert!(std::fs::read_dir(&directory).unwrap().any(|entry| {
        entry
            .unwrap()
            .path()
            .extension()
            .is_some_and(|ext| ext == "inbound")
    }));
    let bad = rtk_testkit::unportable_names(&directory).unwrap();
    assert!(bad.is_empty(), "{bad:?}");
    let ingest = rtk_policy::Right::new("webhook:register:ingest").unwrap();
    awaited("the broker to be back", || async {
        r.base.a.refresh_authority().await.is_ok()
    })
    .await;
    r.base
        .grant(&r.base.alice, |held| {
            held.remove(&ingest);
        })
        .await;
    let rejected = || async {
        r.base
            .alice
            .endpoint
            .control_records(
                r.base.space,
                "rtk.secret.uses-rejected/1".into(),
                rtk_types::Seq(0),
                100,
            )
            .await
            .unwrap()
    };
    let before = rejected().await.len();
    assert!(before > 0);
    r.base.pass_time(&r.clock, DurationMs::from_mins(11)).await;
    r.start_worker();
    awaited(
        "queued signature refusals to reach their space after restart",
        || async { rejected().await.len() > before },
    )
    .await;
    awaited("the waiting event to be decided", || async {
        !r.keeps("waiting when the right went")
    })
    .await;
    tokio::time::sleep(ROUND).await;
    assert!(
        !external()
            .await
            .iter()
            .any(|body| body.contains("waiting when the right went"))
    );
    let dropped = r.view(view.registration).await.undelivered;
    assert!(
        dropped
            .iter()
            .any(|row| row.reason == Some(Outcome::PolicyDenied)),
        "its registrant is told: {dropped:?}"
    );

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

#[test]
fn a_host_that_ends_tls_hands_over_events_on_its_word_alone() {
    world::on_large_stack(host_ingest);
}
async fn host_ingest() {
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    // The team's space is one where the host may read nothing (PC-75), whatever its members hold.
    r.grant(&["webhook:register:ingest"]).await;
    // This one accepts what its host can read, from a member allowed to bring it in.
    let alice = &r.base.alice;
    let open = alice
        .endpoint
        .create_space(
            r.base
                .world
                .pki
                .template(rtk_policy::SpaceTemplate::Community),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    r.base.world.publish(alice, &r.base.a, open).await;
    let mut rights = alice
        .endpoint
        .authority_view(open, alice.principal)
        .await
        .unwrap()
        .rights;
    rights.insert(rtk_policy::Right::new("webhook:register:ingest").unwrap());
    let granted = alice
        .endpoint
        .publish_authority(
            open,
            alice.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                host_exports: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    r.base.a.wait_accepted(granted, sdk::WAIT).await.unwrap();
    alice
        .endpoint
        .publish_managed_policy(&r.base.a, open)
        .await
        .unwrap();
    let ca = &r.base.world.ca;
    let broker = format!("https://127.0.0.1:{}", r.base.world.port);
    let profile = |name: &str, key| IngestProfile {
        profile: name.parse().unwrap(),
        placement: IngestPlacement::I2,
        verification_handle: None,
        key,
        domain: "127.0.0.1".into(),
        sender: None,
    };
    let request = |space, ingest| WebhookRegisterRequest {
        space,
        sink_url: None,
        stance: WebhookStance::E3AtMostOnce,
        ingest: Some(ingest),
        ..r.request(WebhookKind::Ingest)
    };
    let symmetric = "rtk.cap.webhook.ingest.standard-webhooks-v1/1";
    // A name that is not the broker's, a secret in the member's own custody, and a space where the
    // host may read nothing are refused.
    for (space, refused) in [
        (
            open,
            IngestProfile {
                domain: "member.example".into(),
                ..profile(symmetric, None)
            },
        ),
        (
            open,
            IngestProfile {
                verification_handle: Some(rtk_types::SecretHandleId::from_bytes([7; 16])),
                ..profile(symmetric, None)
            },
        ),
        (r.base.space, profile(symmetric, None)),
    ] {
        assert_eq!(
            outcome(
                r.alice
                    .call::<ops::WebhookRegister>(&request(space, refused))
                    .await
                    .reply
            ),
            Outcome::PolicyDenied
        );
    }
    let view = completed(
        r.alice
            .call::<ops::WebhookRegister>(&request(open, profile(symmetric, None)))
            .await
            .reply,
    );
    let first = raw_secret(view.secret.as_ref().expect("shown when it is made"));
    let host_marks = async || {
        alice
            .endpoint
            .space_inventories(open)
            .await
            .unwrap()
            .exported
            .host_readable_disclosures
    };
    assert_eq!(
        host_marks().await,
        1,
        "the host now receives inbound events"
    );
    let url = view.callback_url.clone().unwrap();
    assert!(url.starts_with(&broker), "{url} is the broker's");
    let shown = r.view(view.registration).await;
    assert_eq!(shown.secret, None, "and never again");
    let declaration = shown.declaration.unwrap();
    for told in [
        "verified by the host, not by a member",
        "the host sees every inbound payload",
        "a labeled downgrade, path 4",
        "forgeable by the host",
    ] {
        assert!(declaration.contains(told), "{told:?} in {declaration}");
    }

    let now =
        || i64::try_from(rtk_env::Clock::now(&rtk_env::SystemClock).as_millis() / 1000).unwrap();
    let alarm = standard_event(&first, "evt-1", now(), "the pump stopped");
    assert_eq!(alarm.deliver(ca, &url).await, 200);
    assert_eq!(
        alarm.deliver(ca, &url).await,
        200,
        "a repeat is acknowledged"
    );
    let mut forged = alarm.clone();
    forged.body.push(b' ');
    let mut unsigned = alarm.clone();
    unsigned.headers.remove("webhook-signature");
    let mut huge = alarm.clone();
    huge.body = vec![b'x'; 9 * 1024 * 1024];
    for (refused, status) in [
        (forged, 401),
        (standard_event(&random(), "evt-2", now(), "not theirs"), 401),
        (
            standard_event(&first, "evt-3", now() - 3600, "an hour ago"),
            401,
        ),
        (unsigned, 400),
        (huge, 413),
    ] {
        assert_eq!(refused.deliver(ca, &url).await, status);
    }
    let elsewhere = format!(
        "{broker}/ratatoskr-ingest/{}",
        RegistrationId::from_bytes([9; 16])
    );
    assert_eq!(alarm.deliver(ca, &elsewhere).await, 404);

    // Whoever reads the event is told who vouches for it, and it is there once.
    let external = || async {
        let mut messages = Vec::new();
        for row in alice.endpoint.history(open).await.unwrap() {
            if row.kind == rtk_types::Kind::External {
                messages.push(completed(
                    r.alice
                        .call::<ops::MessageRead>(&MessageRequest {
                            message: row.message,
                        })
                        .await
                        .reply,
                ));
            }
        }
        messages
    };
    awaited("the event", || async { !external().await.is_empty() }).await;
    // A repeat after the event was sealed is handed over again, and is still one message.
    assert_eq!(alarm.deliver(ca, &url).await, 200);
    rtk_env::failpoints::set(
        "webhook.host_unsealable",
        rtk_env::failpoints::Action::Error,
    );
    let refused = standard_event(&first, "evt-unsealable", now(), "cannot be sealed");
    assert_eq!(refused.deliver(ca, &url).await, 200);
    awaited("host event refusal reported", || async {
        r.view(view.registration)
            .await
            .undelivered
            .iter()
            .any(|row| row.reason == Some(Outcome::Malformed))
    })
    .await;
    rtk_env::failpoints::remove("webhook.host_unsealable");
    let second_event = standard_event(&first, "evt-4", now(), "running again");
    assert_eq!(second_event.deliver(ca, &url).await, 200);
    awaited("the next event", || async { external().await.len() >= 2 }).await;
    let held = external().await;
    assert_eq!(held.len(), 2);
    assert_eq!(
        host_marks().await,
        3,
        "one enrollment and two distinct payloads"
    );
    // Someone who joins now never saw the declaration, and is told of it again.
    let (late, _late_client) = r.base.late_member(open).await;
    let third_event = standard_event(&first, "evt-late", now(), "stopped once more");
    assert_eq!(third_event.deliver(ca, &url).await, 200);
    world::vouched_as(
        &late,
        open,
        "stopped once more",
        "verified by the host, not by a member; forgeable by the host",
    )
    .await;
    assert!(held[0].text.as_ref().unwrap().contains("the pump stopped"));
    assert!(held[1].text.as_ref().unwrap().contains("running again"));
    for message in &held {
        assert_eq!(
            message.provenance.as_deref(),
            Some("verified by the host, not by a member; forgeable by the host")
        );
    }

    // A new secret is accepted beside the one it replaces.
    let rotate = |key| WebhookRotateRequest {
        registration: view.registration,
        signing_handle: None,
        key,
    };
    let rotated = completed(
        r.alice
            .call::<ops::WebhookRotate>(&rotate(None))
            .await
            .reply,
    );
    let second = raw_secret(rotated.secret.as_ref().unwrap());
    for (secret, id) in [(&second, "evt-5"), (&first, "evt-6")] {
        let event = standard_event(secret, id, now(), id);
        assert_eq!(event.deliver(ca, &url).await, 200);
    }
    awaited("both", || async { external().await.len() == 5 }).await;
    assert!(!holds(
        r.base.world.dir.path(),
        data_encoding::BASE64.encode(&second).as_bytes()
    ));

    // What no message holds goes from the broker in parts, and into the space as an attachment.
    let words = "y".repeat(700 * 1024);
    let long = standard_event(&first, "evt-long", now(), &words);
    assert_eq!(long.deliver(ca, &url).await, 200);
    awaited("the large event", || async {
        external().await.iter().any(|message| {
            message.attachments.first().is_some_and(|file| {
                file.name == "event.json" && file.size == long.body.len() as u64
            })
        })
    })
    .await;

    // Another deployment's profile holds here as well.
    let publisher =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device);
    let published = rtk_webhooks::ingest::SenderProfile::ratatoskr(
        "ratatoskr:principal/another".into(),
        rtk_webhooks::SigningMode::CompatHmac,
    )
    .publish(&publisher)
    .unwrap();
    let deployment = IngestProfile {
        sender: Some(WebhookSenderProfile {
            signed: published.signed,
            signer: WebhookPublicKey::Ed25519 {
                hex: published.signer,
            },
        }),
        ..profile(symmetric, None)
    };
    let deployment = request(open, deployment);
    let deployment = r.alice.call::<ops::WebhookRegister>(&deployment);
    let deployment = completed(deployment.await.reply);
    let secret = raw_secret(deployment.secret.as_ref().unwrap());
    let old = serde_json::json!({"time": "2020-01-01T00:00:00Z", "text": "long ago"});
    let old = signed_event(&secret, "evt-old", now(), &old);
    let deployment_url = deployment.callback_url.clone().unwrap();
    assert_eq!(old.deliver(ca, &deployment_url).await, 403);

    // A sender that signs with its own key is judged by that key, and by the host all the same.
    let telnyx = ProviderFake::start(ca, Provider::Telnyx).await;
    let hex: [u8; 32] = data_encoding::BASE64
        .decode(telnyx.public_key().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let phones = completed(
        r.alice
            .call::<ops::WebhookRegister>(&request(
                open,
                profile(
                    "rtk.cap.webhook.ingest.telnyx/1",
                    Some(WebhookPublicKey::Ed25519 { hex }),
                ),
            ))
            .await
            .reply,
    );
    assert_eq!(phones.secret, None);
    assert_eq!(phones.signing_keys, [WebhookPublicKey::Ed25519 { hex }]);
    let phones_url = phones.callback_url.clone().unwrap();
    let text = telnyx.text_message(
        &phones_url,
        "EVT1",
        "+15550100099",
        "at the gate",
        &[],
        now(),
    );
    assert_eq!(text.deliver(ca, &phones_url).await, 200);
    awaited("the text", || async {
        external().await.iter().any(|message| {
            message
                .text
                .as_ref()
                .is_some_and(|text| text.contains("at the gate"))
                && message
                    .provenance
                    .as_ref()
                    .is_some_and(|told| told.contains("not by a member"))
        })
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
    let late = standard_event(&second, "evt-7", now(), "too late");
    assert_eq!(late.deliver(ca, &url).await, 404);
    r.close().await;
}

/// What a caller of the local API may do beside bound uses (PRD §7.11 "Using a secret"), with a
/// custodian reached as one on another machine: send one request with the credential where the
/// policy pins it, have a veiled program run and read its one symbol, and spend a budget that is
/// shared through the sequencer. The value is in nothing the endpoint keeps, what is outside the
/// policy reaches nobody, and a space that takes secrets only for X2 members refuses it, because
/// this device declares X1 (§6.15, §12.6).
#[cfg(all(
    feature = "test-support",
    feature = "remote-custodian",
    feature = "egress-proxy"
))]
#[test]
fn a_caller_makes_contained_veiled_and_counted_uses_through_the_local_api() {
    world::on_large_stack(uses_of_every_form);
}
#[cfg(all(feature = "test-support", feature = "remote-custodian"))]
#[test]
fn secret_ends_during_delivery() {
    world::on_large_stack(|| delivery_loses_authority(true));
}

#[cfg(all(feature = "test-support", feature = "remote-custodian"))]
#[test]
fn policy_tightens_during_delivery() {
    world::on_large_stack(|| delivery_loses_authority(false));
}

#[cfg(all(feature = "test-support", feature = "remote-custodian"))]
async fn delivery_loses_authority(end_secret: bool) {
    let _serial = SERIAL.lock().await;
    let r = Running::start("", None).await;
    r.grant(&["secret:use"]).await;
    let origin = r.url.strip_suffix("/hook").unwrap().to_owned();
    let custody = Custody::claiming(
        rtk_types::CustodianClass::Sc1,
        &r.base.world.ca,
        std::slice::from_ref(&origin),
    )
    .await;
    let mut context = (*r.alice.context).clone();
    let handle = custody
        .secret(
            &context.state_dir,
            &r.base.alice,
            r.base.space,
            rtk_types::SecretKind::MacKey,
            shared_secret(&random()).as_bytes(),
            vec![deliveries(&origin, "/hook")],
        )
        .await;
    context.custodian = Some(rtkd_core::custody::CustodianPeer::Remote(Arc::new(
        custody.remote(&context.state_dir, true).await,
    )));
    let context = Arc::new(context);
    let call = async || {
        use_through_api(
            &context,
            r.base.space,
            handle,
            21,
            "bound:webhook-v1:deliver_event",
            serde_json::json!({
                "parameters":{"path":"/hook","msg_id":"event-3","repeat":false},
                "content_base64":data_encoding::BASE64.encode(&written("event-3"))
            }),
        )
        .await
    };
    r.sink.queue_reply(Answer::Delay(Duration::from_secs(3)));
    let (first, ()) = tokio::join!(call(), async {
        assert_eq!(r.sink.wait_for(1, PATIENCE).await.len(), 1);
        if end_secret {
            rtkd_core::ops::dispatch(
                rtk_api::OperationId::SecretRevoke,
                rtk_api::Request::SecretRevoke(rtk_api::dto::SecretRequest { handle }),
                context.clone(),
            )
            .await
            .unwrap();
        } else {
            r.base
                .grant(&r.base.alice, |rights| {
                    assert!(rights.remove(&rtk_policy::Right::new("secret:use").unwrap()));
                })
                .await;
        }
    });
    let again = call().await;
    assert_eq!(r.sink.deliveries().len(), 1);
    for reply in [&first, &again] {
        assert!(
            matches!(reply, Reply::Reported { outcome: Outcome::OutcomeUnknown { .. }, reason: Some(reason), .. } if !reason.is_empty()),
            "first {first:?}, repeat {again:?}"
        );
    }
    drop(context);
    r.close().await;
}

/// One `secret.use` of the local API, under the request ID that `id` stands for.
#[cfg(all(feature = "test-support", feature = "remote-custodian"))]
async fn use_through_api(
    context: &Arc<rtkd_core::ops::DispatchContext>,
    space: SpaceId,
    handle: rtk_types::SecretHandleId,
    id: u8,
    use_name: &str,
    args: serde_json::Value,
) -> Reply<rtk_api::dto::SecretUseResult> {
    let endpoint = context.endpoint().unwrap();
    let request = rtk_api::Request::SecretUse(rtk_api::dto::SecretUseRequest {
        space,
        request: rtk_types::RequestId::from_bytes([id; 16]),
        handle,
        use_name: use_name.into(),
        args,
        deadline: endpoint
            .endpoint()
            .now()
            .saturating_add(DurationMs::from_mins(5)),
    });
    let answer =
        rtkd_core::ops::dispatch(rtk_api::OperationId::SecretUse, request, context.clone())
            .await
            .unwrap();
    serde_json::from_value::<rtk_api::dto::Response<rtk_api::dto::SecretUseResult>>(answer)
        .unwrap()
        .reply
}
#[cfg(all(
    feature = "test-support",
    feature = "remote-custodian",
    feature = "egress-proxy"
))]
fn contained(origin: &str) -> UseClause {
    UseClause {
        name: "contained-0".into(),
        form: UseForm::Contained {
            form: rtk_secrets::policy::ContainedForm::HttpHeader,
            position: "authorization".into(),
            method: Some("POST".into()),
            path_prefix: Some("/hook".into()),
        },
        ..bound("contained", "http", origin, &[], EffectClass::E3)
    }
}
#[cfg(all(
    feature = "test-support",
    feature = "remote-custodian",
    feature = "egress-proxy"
))]
async fn uses_of_every_form() {
    use rtk_secrets::budget::{BudgetMode, BudgetPolicy};
    let _serial = SERIAL.lock().await;
    let r = Running::start_as(rtk_proto::PrincipalKind::Agent, "", None).await;
    r.grant(&["secret:use"]).await;
    let origin = r.url.strip_suffix("/hook").unwrap().to_owned();
    let token = data_encoding::HEXLOWER.encode(&random());
    // The stand-in for a cell answers 2 for this value under the policy's argument, 3 for others.
    let program = [5; 32];
    let expected = token.clone();
    let run: rtk_custodian::cells::VeiledProgram = Arc::new(move |value, arguments| {
        let same = value == expected.as_bytes() && arguments == ["check"];
        if same { 2 } else { 3 }
    });
    let custody = Custody::with_cells(
        rtk_types::CustodianClass::Sc1,
        &r.base.world.ca,
        std::slice::from_ref(&origin),
        rtk_custodian::CellBackend::Test(Arc::new([(program, run)].into())),
    )
    .await;
    let veiled = UseClause {
        name: "veiled-0".into(),
        form: UseForm::VeiledAt {
            form: rtk_secrets::policy::ContainedForm::Stdin,
            position: String::new(),
        },
        destination: Destination::Executable {
            digest: program,
            arguments: vec!["check".into()],
        },
        class: UseClass::Veiled,
        parameters: Default::default(),
        charged: true,
        response_alphabet: rtk_secrets::ledger::Charge::bits(2).unwrap(),
        rate: None,
        ..bound("veiled", "run", &origin, &[], EffectClass::E1)
    };
    let mut context = (*r.alice.context).clone();
    context.custodian = Some(rtkd_core::custody::CustodianPeer::Remote(Arc::new(
        custody.remote(&context.state_dir, true).await,
    )));
    let context = Arc::new(context);
    let made = async |space: SpaceId, clauses: Vec<UseClause>, counted: Option<u64>| {
        let budget = BudgetPolicy {
            carry: None,
            grown: None,
            mode: counted.map_or(BudgetMode::None, |_| BudgetMode::Sequenced),
            count: counted,
            slices: vec![],
        };
        custody
            .budgeted(
                &context.state_dir,
                &r.base.alice,
                space,
                rtk_types::SecretKind::Token,
                token.as_bytes(),
                clauses,
                budget,
            )
            .await
    };
    let call = async |space, handle, id, use_name: &str, args| {
        use_through_api(&context, space, handle, id, use_name, args).await
    };
    let done = |reply: Reply<rtk_api::dto::SecretUseResult>| match reply {
        Reply::Completed { result } => result,
        reply => panic!("a use the policy allows: {reply:?}"),
    };
    // The secret's ID stands where the credential goes.
    let post = |handle: rtk_types::SecretHandleId, path: &str, credential: bool| {
        let id = handle.to_string();
        let id = if credential {
            id.strip_prefix("secret:").unwrap()
        } else {
            "nothing"
        };
        serde_json::json!({
            "request": {
                "method": "POST",
                "path": path,
                "headers": {"Authorization": format!("Bearer {id}"), "content-type": "text/plain"},
            },
            "content_base64": data_encoding::BASE64.encode(b"built"),
        })
    };
    let space = r.base.space;
    // All are made before the first use: from then on the daemon alone opens its record of secrets.
    let handle = made(space, vec![contained(&origin), veiled], None).await;
    let counted = made(space, vec![contained(&origin)], Some(2)).await;
    // A `swarm` takes secrets for X2 members only, whoever named the use.
    let alice = &r.base.alice;
    let swarm = alice
        .endpoint
        .create_space(
            r.base.world.pki.template(rtk_policy::SpaceTemplate::Swarm),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    alice
        .endpoint
        .publish_space(&r.base.a, swarm)
        .await
        .unwrap();
    let view = alice.endpoint.authority_view(swarm, alice.principal).await;
    let mut rights = view.unwrap().rights;
    rights.insert(rtk_policy::Right::new("secret:use").unwrap());
    let named = alice
        .endpoint
        .publish_authority(
            swarm,
            alice.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                contained_secret_uses: ["contained-0".to_owned()].into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    r.base.a.wait_accepted(named, PATIENCE).await.unwrap();
    let strict = made(swarm, vec![contained(&origin)], None).await;

    // Contained: once, whoever asks again, and labeled for what it is.
    let first = done(
        call(
            space,
            handle,
            1,
            "contained-0",
            post(handle, "/hook/a", true),
        )
        .await,
    );
    assert_eq!(first.output["status"], 200, "{:?}", first.output);
    assert!(first.reveal_equivalent && first.attempt.is_some());
    let sent = r.sink.wait_for(1, PATIENCE).await.remove(0);
    assert_eq!(
        (sent.path.as_str(), sent.body.as_ref()),
        ("/hook/a", &b"built"[..])
    );
    assert_eq!(header(&sent, "authorization"), format!("Bearer {token}"));
    let again = done(
        call(
            space,
            handle,
            1,
            "contained-0",
            post(handle, "/hook/a", true),
        )
        .await,
    );
    assert_eq!(again.output, first.output);
    assert_eq!(
        outcome(
            call(
                space,
                handle,
                1,
                "contained-0",
                post(handle, "/hook/b", true)
            )
            .await
        ),
        Outcome::CasConflict,
        "another request under the same ID"
    );
    // Outside the policy's path, without a place for the credential, or in another use's shape.
    for (id, args) in [
        (2, post(handle, "/elsewhere", true)),
        (3, post(handle, "/hook/c", false)),
        (4, serde_json::json!({"parameters": {}})),
    ] {
        let refused = outcome(call(space, handle, id, "contained-0", args).await);
        assert!(
            matches!(refused, Outcome::SecretUseDenied { .. }),
            "{refused:?}"
        );
    }
    assert_eq!(r.sink.deliveries().len(), 1);

    // Veiled: the program and its arguments are the policy's, and one symbol comes back.
    let answer = done(call(space, handle, 5, "veiled-0", serde_json::json!({})).await);
    assert_eq!(answer.output, serde_json::json!({"symbol": 2}));
    assert_eq!(answer.use_class, UseClass::Veiled);
    assert!(!answer.reveal_equivalent && answer.attempt.is_none());
    let args = serde_json::json!({"parameters": {"argument": "other"}});
    assert!(matches!(
        outcome(call(space, handle, 6, "veiled-0", args).await),
        Outcome::SecretUseDenied { .. }
    ));

    // A budget shared through the sequencer: two uses, and never a third.
    for id in [7, 8] {
        done(
            call(
                space,
                counted,
                id,
                "contained-0",
                post(counted, "/hook/n", true),
            )
            .await,
        );
    }
    assert_eq!(
        outcome(
            call(
                space,
                counted,
                9,
                "contained-0",
                post(counted, "/hook/n", true)
            )
            .await
        ),
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(r.sink.deliveries().len(), 3);

    // The swarm refuses it, although its use is named there.
    let refused = call(
        swarm,
        strict,
        10,
        "contained-0",
        post(strict, "/hook/x", true),
    )
    .await;
    let Reply::Reported {
        outcome, reason, ..
    } = refused
    else {
        panic!("a use of the class X1 in a swarm: {refused:?}")
    };
    assert_eq!(outcome, Outcome::UnsupportedForRecipient);
    assert!(reason.is_some_and(|reason| reason.contains("agents are confined")));
    assert_eq!(r.sink.deliveries().len(), 3);

    assert!(!holds(&context.state_dir, token.as_bytes()));
    drop(context);
    r.close().await;
}

/// A call to a model's provider through the local API (PRD §14.3): it reserves its defensible
/// maximum against the ledger the caller names, settles on the usage the provider reported, and
/// costs nothing where the custodian refused it. One whose answer is lost holds the maximum, and
/// asking again never calls the provider a second time.
#[cfg(all(
    feature = "test-support",
    feature = "remote-custodian",
    feature = "adapter-llm"
))]
#[test]
fn a_provider_call_through_the_local_api_settles_its_reservation() {
    world::on_large_stack(provider_call);
}
#[cfg(all(
    feature = "test-support",
    feature = "remote-custodian",
    feature = "adapter-llm"
))]
async fn provider_call() {
    use rtk_custodian::adapter::llm::{Conversation, Message, Role};
    use rtk_delivery::{BudgetCommand, BudgetId};
    use rtk_testkit::credential_api::{COMPLETION_TOKENS, CredentialApi, PROMPT_TOKENS};
    let _serial = SERIAL.lock().await;
    let r = Running::start_as(rtk_proto::PrincipalKind::Agent, "", None).await;
    r.grant(&["secret:use", "spend"]).await;
    let key = data_encoding::HEXLOWER.encode(&random());
    let api = CredentialApi::start(&r.base.world.ca, key.as_bytes()).await;
    let origin = api.origin();
    let custody = Custody::claiming(
        rtk_types::CustodianClass::Sc1,
        &r.base.world.ca,
        std::slice::from_ref(&origin),
    )
    .await;
    let mut context = (*r.alice.context).clone();
    context.custodian = Some(rtkd_core::custody::CustodianPeer::Remote(Arc::new(
        custody.remote(&context.state_dir, true).await,
    )));
    let context = Arc::new(context);
    let space = r.base.space;
    let generate = |uses| {
        let mut clause = bound(
            "openai",
            "generate",
            &origin,
            &[
                (
                    "model",
                    ParameterRule::Enumeration(["gpt-test".to_owned()].into()),
                ),
                ("max_tokens", ParameterRule::Integer { min: 1, max: 4096 }),
                ("reservation_sha256", ParameterRule::Text { max_bytes: 64 }),
            ],
            EffectClass::E3,
        );
        clause.form = UseForm::Bound {
            adapter: "openai".into(),
            operation: "generate".into(),
            domain: "llm".into(),
        };
        clause.rate = Some(rtk_secrets::budget::Rate {
            count: uses,
            per: DurationMs::from_hours(1),
        });
        clause
    };
    let made = async |uses| {
        custody
            .secret(
                &context.state_dir,
                &r.base.alice,
                space,
                rtk_types::SecretKind::Token,
                key.as_bytes(),
                vec![generate(uses)],
            )
            .await
    };
    let handle = made(3).await;
    let ledger = BudgetId([7; 16]);
    let endpoint = &r.base.alice.endpoint;
    let advisory = BudgetId([8; 16]);
    let price = |version, output_price| rtk_delivery::PriceTable {
        version: rtk_types::Generation(version),
        input_price: 1,
        output_price,
    };
    let binding = |ledger, prices| BudgetCommand::BindProvider {
        report_key: None,
        model: rtk_delivery::ProviderModel {
            adapter: "openai".into(),
            model: "gpt-test".into(),
        },
        limits: rtk_delivery::CostInput {
            max_input: Some(262_144),
            max_output: Some(4096),
            provider_output_cap: true,
            tool_cost: Some(0),
        },
        ledger,
        prices,
    };
    for (ledger, mode) in [
        (ledger, rtk_delivery::BudgetMode::Strict),
        (advisory, rtk_delivery::BudgetMode::Advisory),
    ] {
        endpoint
            .monetary_budget(BudgetCommand::Create {
                ledger,
                mode,
                control: rtk_delivery::CredentialControl::Controlled,
                ceiling: 10_000_000,
                concurrency: 4,
            })
            .await
            .unwrap();
    }
    endpoint
        .monetary_budget(BudgetCommand::Prices {
            ledger,
            prices: price(1, 99),
        })
        .await
        .unwrap();
    endpoint
        .monetary_budget(binding(advisory, None))
        .await
        .unwrap();
    let conversation = rtk_codec::to_vec(&Conversation {
        stream: false,
        messages: vec![Message {
            role: Role::User,
            text: "say hello".into(),
        }],
    })
    .unwrap();
    let arguments = |budget: Option<BudgetId>| {
        let mut arguments = serde_json::json!({
            "parameters": {"model": "gpt-test", "max_tokens": 64},
            "content_base64": data_encoding::BASE64.encode(&conversation),
        });
        if let Some(ledger) = budget {
            arguments["budget"] = serde_json::to_value(Rce::new(&ledger).unwrap()).unwrap();
        }
        arguments
    };
    let call = async |id, budgeted: bool| {
        let arguments = arguments(budgeted.then_some(ledger));
        use_through_api(
            &context,
            space,
            handle,
            id,
            "bound:openai:generate",
            arguments,
        )
        .await
    };
    let amounts = async || {
        let view = endpoint.monetary_budget_view(ledger).await.unwrap();
        (view.reserved, view.settled, view.disputed)
    };

    let preview = async |handle, id, ledger| {
        let preview = rtk_api::dto::PreflightRequest {
            action: rtk_api::dto::PreflightAction::SecretUse(rtk_api::dto::SecretUseRequest {
                space,
                request: rtk_types::RequestId::from_bytes([id; 16]),
                handle,
                use_name: "bound:openai:generate".into(),
                args: arguments(Some(ledger)),
                deadline: endpoint.now().saturating_add(DurationMs::from_mins(5)),
            }),
            cached_only: true,
        };
        let answer = rtkd_core::ops::dispatch(
            rtk_api::OperationId::Preflight,
            rtk_api::Request::Preflight(preview),
            context.clone(),
        )
        .await
        .unwrap();
        completed(
            serde_json::from_value::<rtk_api::dto::Response<rtk_api::dto::PreflightResult>>(answer)
                .unwrap()
                .reply,
        )
    };
    // A ledger price alone cannot price generation. A binding with no prices
    // is a different case, permitted only on the advisory ledger.
    let missing = preview(handle, 6, ledger).await;
    assert_eq!(missing.secrets[0].outcome, Some(Outcome::BudgetUnboundable));
    let warning = "advisory ledger has no defensible maximum";
    assert!(!missing.unknown.iter().any(|item| item == warning));
    assert_eq!(outcome(call(6, true).await), Outcome::BudgetUnboundable);
    let advisory_handle = made(1).await;
    let unpriced = preview(advisory_handle, 7, advisory).await;
    assert_eq!(unpriced.secrets[0].outcome, None);
    assert_eq!(unpriced.reservation_maximum, None);
    assert!(unpriced.unknown.iter().any(|item| item == warning));

    endpoint
        .monetary_budget(binding(ledger, Some(price(1, 5))))
        .await
        .unwrap();
    let first = preview(handle, 3, ledger).await;
    assert_eq!(first.reservation_maximum, Some(262_144 + 64 * 5));
    endpoint
        .monetary_budget(binding(ledger, Some(price(2, 10))))
        .await
        .unwrap();
    let quote = preview(handle, 3, ledger).await;
    assert_ne!(first.snapshot, quote.snapshot);
    assert_eq!(quote.reservation_maximum, Some(262_144 + 64 * 10));
    assert_eq!(amounts().await, (0, 0, 0));
    assert_eq!(outcome(call(1, false).await), Outcome::BudgetDenied);
    assert!(api.completions().is_empty(), "no ledger, no call");

    let usage = PROMPT_TOKENS + 10 * COMPLETION_TOKENS;
    let answered = serde_json::json!({
        "text": "hello",
        "input_tokens": PROMPT_TOKENS,
        "output_tokens": COMPLETION_TOKENS,
    });
    for _ in 0..2 {
        assert_eq!(completed(call(2, true).await).output, answered);
        assert_eq!(amounts().await, (0, usage, 0));
        assert_eq!(api.completions(), [64], "called once, with its limit");
    }

    // The provider did the work, and its answer never comes.
    api.hold_completion();
    // openai.toml permits 262,144 input bytes at one unit each. The caller asks
    // for 64 output tokens at ten units each, with no additional tool charge.
    let maximum = 262_144 + 64 * 10;
    let (lost, in_flight) = tokio::join!(call(3, true), async {
        api.completion_accepted().await;
        amounts().await
    });
    assert_eq!(in_flight, (maximum, usage, 0));
    assert_eq!(Some(in_flight.0), quote.reservation_maximum);
    assert!(matches!(outcome(lost), Outcome::OutcomeUnknown { .. }));
    let held = (0, usage + maximum, maximum);
    assert_eq!(amounts().await, held);
    // Consume the first disconnect, leaving the provider in hold mode for the next call.
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        api.completion_disconnected(),
    )
    .await
    .expect("timed-out connection closed");
    assert!(matches!(
        outcome(call(3, true).await),
        Outcome::OutcomeUnknown { .. }
    ));
    assert_eq!(api.completions(), [64, 64]);
    assert_eq!(amounts().await, held);

    // A sequenced request cancellation must close the remote custodian's
    // provider connection while the provider is still holding its response.
    let (cancelled, ()) = tokio::join!(call(4, true), async {
        api.completion_accepted().await;
        let id = endpoint
            .safety_control(
                space,
                rtk_delivery::SafetyCommand::Cancel {
                    request: rtk_types::RequestId::from_bytes([4; 16]),
                    cleanup: vec![],
                    reason: "stop generation".into(),
                },
            )
            .await
            .unwrap();
        r.base.a.wait_accepted(id, PATIENCE).await.unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            api.completion_disconnected(),
        )
        .await
        .expect("provider observed cancellation");
    });
    assert!(matches!(outcome(cancelled), Outcome::OutcomeUnknown { .. }));
    let held = (0, usage + 2 * maximum, 2 * maximum);
    assert_eq!(amounts().await, held);
    api.release_completion();

    // The fourth use within the hour is refused by the custodian, before anything is sent.
    let refused = outcome(call(5, true).await);
    assert!(
        !matches!(refused, Outcome::OutcomeUnknown { .. }),
        "{refused:?}"
    );
    assert_eq!(api.completions(), [64, 64, 64]);
    assert_eq!(amounts().await, held, "its reservation is released");

    let unpriced_call = use_through_api(
        &context,
        space,
        advisory_handle,
        7,
        "bound:openai:generate",
        arguments(Some(advisory)),
    )
    .await;
    assert_eq!(completed(unpriced_call).output, answered);
    assert_eq!(api.completions(), [64, 64, 64, 64]);

    assert!(!holds(&context.state_dir, key.as_bytes()));
    drop(context);
    r.close().await;
}

#[cfg(all(feature = "test-support", feature = "remote-custodian"))]
#[test]
fn a_signed_webhook_lost_after_the_sink_replied_is_settled_only_by_its_status() {
    world::on_large_stack(lost_sink_answers);
}

#[cfg(all(feature = "test-support", feature = "remote-custodian"))]
async fn lost_sink_answers() {
    let _serial = SERIAL.lock().await;
    let r = Running::start_as(rtk_proto::PrincipalKind::Agent, "", None).await;
    r.grant(&["webhook:register:egress", "secret:use", "reconcile"])
        .await;
    let origin = r.url.strip_suffix("/hook").unwrap();
    let handle = r
        .custody
        .secret(
            &r.alice.context.state_dir,
            &r.base.alice,
            r.base.space,
            rtk_types::SecretKind::MacKey,
            shared_secret(&random()).as_bytes(),
            vec![deliveries(origin, "/hook")],
        )
        .await;
    let view = approved(
        &r,
        &WebhookRegisterRequest {
            stance: WebhookStance::E3AtMostOnce,
            signing: WebhookSigning::CompatHmac,
            signing_handle: Some(handle),
            selector: Some("kind:text".into()),
            ..r.request(WebhookKind::Egress)
        },
    )
    .await;
    let id = r.prove(&view).await.registration;
    let lose = async |text: &'static str| {
        rtk_env::failpoints::set("executor.pb3", rtk_env::failpoints::Action::Error);
        let message = r.says(text, |_| {}).await;
        r.becomes(id, message, WebhookUndeliveredState::OutcomeUnknown)
            .await;
        rtk_env::failpoints::remove("executor.pb3");
        message
    };
    let delivered = lose("accepted").await;
    r.sink.queue_reply(Answer::Fail(404));
    let rejected = lose("declined").await;
    r.sink.queue_reply(Answer::Fail(500));
    let ambiguous = lose("unknown").await;
    r.stop_worker().await;
    let mut context = (*r.alice.context).clone();
    context.custodian = Some(rtkd_core::custody::CustodianPeer::Remote(Arc::new(
        r.custody.remote(&context.state_dir, true).await,
    )));
    context.close_joins().await;
    context.resume_joins().await;
    r.start_worker();
    awaited("the acknowledged delivery to leave the queue", || async {
        r.undelivered(id, delivered).await.is_none()
    })
    .await;
    r.becomes(id, rejected, WebhookUndeliveredState::Rejected)
        .await;
    r.becomes(id, ambiguous, WebhookUndeliveredState::OutcomeUnknown)
        .await;
    context.close_joins().await;
    assert_eq!(r.sink.deliveries().len(), 3);
    drop(context);
    r.close().await;
}

/// PRD §4.7, §17.3. Both registrations belong to the same principal. Losing the phone ends
/// only its registration, including the retry the broker has already written to disk.
/// The post-restart inventory requires permanent removal on revocation (g-outgoing, 13-10).
/// Suppressing the delivery alone would leave the registration listed.
#[test]
fn a_revoked_devices_pending_ping_stays_removed_after_broker_restart() {
    world::on_large_stack(revoked_ping);
}

async fn revoked_ping() {
    use rtk_broker::wire::{
        AuthorityAck, OwnPings, OwnPingsResult, PingHook, PingHookAction, PingHookStatus,
        RevokeSubmit,
    };
    let _serial = SERIAL.lock().await;
    let mut r = Running::start("", None).await;
    let space = r.base.space;
    let phone = r.base.alice.link_device(&r.base.world.pki, 72194).await;
    r.base.world.register(&phone).await;
    let mobile = r.base.admits(&r.base.alice, space, &phone, &[]).await;
    for member in [&r.base.alice, &r.base.bob, &phone] {
        world::acknowledge_pending(member, space).await;
    }
    r.grant(&["webhook:register:ping"]).await;
    let daemon = Daemon::start_for(&r.base, &phone, mobile.clone()).await;
    let request = r.request(WebhookKind::Ping);
    let lost = completed(daemon.call::<ops::WebhookRegister>(&request).await.reply);
    let kept = completed(r.alice.call::<ops::WebhookRegister>(&request).await.reply);
    r.says("waiting for delivery", |_| {}).await;
    let challenge = lost.challenge.as_ref().unwrap();
    let path = challenge
        .url
        .strip_prefix(r.url.strip_suffix("/hook").unwrap())
        .unwrap();
    r.sink
        .install_challenge(path.to_owned(), challenge.token.clone());
    r.sink.queue_reply(Answer::Fail(500));
    completed(
        daemon
            .call::<ops::WebhookVerify>(&RegistrationRequest {
                registration: lost.registration,
            })
            .await
            .reply,
    );
    let first = r.sink.wait_for(1, PATIENCE).await;
    assert_eq!(signed_by(&first[0], &lost.signing_keys), 1);
    let inspect = PingHook {
        space,
        action: PingHookAction::Inspect(lost.registration),
    };
    awaited("the phone's ping to be waiting for retry", || async {
        mobile
            .request::<_, PingHookStatus>(&inspect, sdk::WAIT)
            .await
            .is_ok_and(|s| s.retrying > 0)
    })
    .await;
    let revoke = RevokeSubmit {
        id: rtk_proto::RevocationId::from_bytes([87; 16]),
        target: rtk_proto::RevocationTarget::Device {
            principal: phone.principal,
            device: phone.device,
        },
        compromised_since: None,
        requested_at: r.base.alice.endpoint.now(),
    };
    r.base
        .a
        .request::<_, AuthorityAck>(&revoke, sdk::WAIT)
        .await
        .unwrap();
    daemon.close().await;
    mobile.stop().await.ok();
    r.base.world.restart().await;
    r.base.a.connected(sdk::WAIT).await.unwrap();
    r.base.b.connected(sdk::WAIT).await.unwrap();
    r.prove(&kept).await;
    let before = r.sink.deliveries().len();
    r.says("after the restart", |_| {}).await;
    let seen = r.sink.wait_for(before + 1, PATIENCE).await;
    assert_eq!(signed_by(seen.last().unwrap(), &kept.signing_keys), 1);
    tokio::time::sleep(ROUND).await;
    let active: OwnPingsResult = r
        .base
        .a
        .request(&OwnPings { space }, sdk::WAIT)
        .await
        .unwrap();
    assert_eq!(active.registrations, vec![kept.registration]);
    assert!(
        r.sink
            .deliveries()
            .iter()
            .skip(1)
            .all(|delivery| signed_by(delivery, &lost.signing_keys) == 0)
    );
    r.close().await;
}

#[test]
fn omitted_delivery_options_are_conservative() {
    let request: WebhookRegisterRequest = serde_json::from_value(serde_json::json!({
        "space": SpaceId::from_bytes([3;16]), "kind":"egress", "sink_url":"https://example.org/hook"
    }))
    .unwrap();
    assert_eq!(request.scope, ExternalEffectScope::Unknown);
    assert_eq!(request.stance, WebhookStance::E3AtMostOnce);
    assert_eq!(request.signing, WebhookSigning::Ed25519);
}

#[test]
fn retry_after_restart_keeps_one_identity_and_reports_uncertainty() {
    world::on_large_stack(retry_history);
}
async fn retry_history() {
    let _serial = SERIAL.lock().await;
    let (r, id) = repeatable().await;
    r.sink.queue_reply(Answer::Fail(503));
    let message = r.says("one event", |_| {}).await;
    r.sink.wait_for(1, PATIENCE).await;
    r.stop_worker().await;
    assert_eq!(r.sink.deliveries().len(), 1, "no immediate second POST");
    let event = r.undelivered(id, message).await.unwrap().event;
    r.base.pass_time(&r.clock, DurationMs::from_mins(40)).await;
    r.start_worker();
    let seen = r.sent_again(id, message, 2).await;
    awaited("the retry to settle", || async {
        r.undelivered(id, message).await.is_none()
    })
    .await;
    assert_eq!(seen[0].body, seen[1].body);
    assert_eq!(header(&seen[1], "webhook-id"), event);
    let (solo, _) = r
        .alice
        .context
        .endpoint()
        .unwrap()
        .ensure_solo()
        .await
        .unwrap();
    let entries = r
        .base
        .alice
        .endpoint
        .disclosures(solo, None, 16)
        .await
        .unwrap();
    assert_eq!(entries.len(), 2);
    let first = &entries[0].outcome.as_ref().unwrap().statement;
    let second = &entries[1].outcome.as_ref().unwrap().statement;
    assert_ne!(first.request_id, second.request_id);
    assert_ne!(first.attempt_id, second.attempt_id);
    assert_eq!(first.effect_id, second.effect_id);
    for entry in entries {
        let evidence = serde_json::to_value(&entry.intent.statement).unwrap();
        assert_eq!(
            evidence["webhook"]["payload_digest"],
            serde_json::json!(rtk_crypto::sha256(&seen[0].body))
        );
        assert_eq!(evidence["webhook"]["internal_exception"], true);
    }
    let explanation = r.explain(id).await.detail.unwrap();
    let view = serde_json::to_value(r.view(id).await).unwrap();
    for value in [&explanation, &view] {
        assert_eq!(value["possible_duplicates"][&event], 1);
    }
    assert!(explanation.to_string().contains("no bound"));
    r.close().await;
}

#[test]
fn a_lost_event_file_never_authorizes_different_bytes() {
    world::on_large_stack(lost_file);
}
async fn lost_file() {
    let _serial = SERIAL.lock().await;
    let (r, id) = repeatable().await;
    let message = r.unanswered(id, "keep exactly this").await;
    r.stop_worker().await;
    let before = r.sink.deliveries().len();
    let directory = r.alice.context.state_dir.join("webhooks");
    let file = std::fs::read_dir(directory)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|ext| ext == "event"))
        .unwrap();
    std::fs::remove_file(file).unwrap();
    r.base.pass_time(&r.clock, DurationMs::from_mins(40)).await;
    r.road.is(OPEN);
    r.start_worker();
    let other = r.says("later", |_| {}).await;
    r.sent_again(id, other, before + 1).await;
    awaited("later event", || async {
        r.undelivered(id, other).await.is_none()
    })
    .await;
    assert_eq!(r.sink.deliveries().len(), before + 1);
    assert_eq!(
        r.undelivered(id, message).await.unwrap().state,
        WebhookUndeliveredState::OutcomeUnknown
    );
    r.close().await;
}

#[test]
fn a_thread_denial_stops_a_waiting_export() {
    world::on_large_stack(narrow_thread);
}
async fn narrow_thread() {
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    let _serial = SERIAL.lock().await;
    let (r, id) = repeatable().await;
    r.road.is(CLOSED);
    let message = r.says("private thread", |_| {}).await;
    awaited("first attempt", || async {
        r.undelivered(id, message)
            .await
            .is_some_and(|row| row.reason.is_some())
    })
    .await;
    r.stop_worker().await;
    let author = &r.base.bob.endpoint;
    let space = r.base.space;
    let thread = author.space_info(space).await.unwrap().main_thread;
    let mut next = author.consent_for_narrowing().await.unwrap();
    next.base_version = Some(next.version);
    next.version += 1;
    next.rules.push(
        ConsentRule::new(
            ConsentSubject::Anyone,
            ConsentAction::Derivatives,
            ConsentDecision::Deny,
            None,
            ConsentScope::Thread(space, thread),
            None,
            false,
            None,
            None,
        )
        .unwrap(),
    );
    let version = next.version;
    author.narrow_consent(next).await.unwrap();
    r.base.b.flush();
    awaited("thread decision", || async {
        r.base
            .alice
            .endpoint
            .derivative_narrowing(space, r.base.bob.principal)
            .await
            .unwrap()
            .is_some_and(|p| p.statement.version >= version)
    })
    .await;
    r.road.is(OPEN);
    r.base.pass_time(&r.clock, DurationMs::from_mins(2)).await;
    r.start_worker();
    tokio::time::sleep(ROUND).await;
    assert!(r.sink.deliveries().is_empty());
    assert_eq!(
        r.undelivered(id, message).await.unwrap().state,
        WebhookUndeliveredState::Skipped
    );
    r.close().await;
}

#[test]
fn a_second_dead_letter_does_not_renew_the_redrive_window() {
    world::on_large_stack(late_redrive);
}
async fn late_redrive() {
    let _serial = SERIAL.lock().await;
    let (r, id) = repeatable().await;
    r.road.is(CLOSED);
    let message = r.says("redrive deadline", |_| {}).await;
    awaited("first attempt", || async {
        r.undelivered(id, message)
            .await
            .is_some_and(|row| row.reason.is_some())
    })
    .await;
    r.base.pass_time(&r.clock, DurationMs::from_hours(25)).await;
    r.becomes(id, message, WebhookUndeliveredState::DeadLettered)
        .await;
    r.base.pass_time(&r.clock, DurationMs::from_days(4)).await;
    r.bob_allows().await;
    let request = WebhookRedriveRequest {
        registration: id,
        message,
    };
    awaited("first redrive", || async {
        matches!(
            r.alice.call::<ops::WebhookRedrive>(&request).await.reply,
            Reply::Completed { .. }
        )
    })
    .await;
    awaited("next attempt", || async {
        r.undelivered(id, message).await.is_some_and(|row| {
            row.reason.is_some() && row.state == WebhookUndeliveredState::Retrying
        })
    })
    .await;
    r.base.pass_time(&r.clock, DurationMs::from_hours(25)).await;
    r.becomes(id, message, WebhookUndeliveredState::DeadLettered)
        .await;
    r.base.pass_time(&r.clock, DurationMs::from_days(3)).await;
    r.bob_allows().await;
    r.road.is(OPEN);
    awaited("renewed challenge", || async {
        r.view(id).await.challenge.is_some()
    })
    .await;
    r.prove(&r.view(id).await).await;
    assert_eq!(
        outcome(r.alice.call::<ops::WebhookRedrive>(&request).await.reply),
        Outcome::PolicyDenied
    );
    assert!(r.sink.deliveries().is_empty());
    r.close().await;
}

#[test]
fn removal_while_connecting_stops_the_post() {
    world::on_large_stack(remove_before_post);
}
async fn remove_before_post() {
    let _serial = SERIAL.lock().await;
    let (r, registration) = repeatable().await;
    r.road.is(HOLD_TLS);
    r.says("removed while connecting", |_| {}).await;
    awaited("connecting", || async {
        r.road.state.load(Ordering::SeqCst) == CONNECTING
    })
    .await;
    let _: rtk_broker::wire::WebhookRemoved = r
        .base
        .a
        .request(
            &rtk_broker::wire::WebhookRemove {
                space: r.base.space,
                registration,
            },
            sdk::WAIT,
        )
        .await
        .unwrap();
    r.road.is(OPEN);
    awaited("registration removal", || async {
        r.view(registration).await.state == WebhookState::Removed
    })
    .await;
    tokio::time::sleep(ROUND).await;
    assert!(r.sink.deliveries().is_empty());
    r.close().await;
}

#[test]
fn operator_policy_applies_before_egress_approval() {
    world::on_large_stack(operator_policy);
}
async fn operator_policy() {
    let _serial = SERIAL.lock().await;
    let r = Running::start(
        "allowed_origins = [\"https://example.org\"]\nsource_address = \"127.0.0.1\"\n",
        None,
    )
    .await;
    r.grant(&["webhook:register:egress"]).await;
    let request = r.request(WebhookKind::Egress);
    assert_eq!(
        outcome(r.alice.call::<ops::WebhookRegister>(&request).await.reply),
        Outcome::PolicyDenied
    );
    let path = r.alice.context.state_dir.join("daemon.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    let origin = r.url.strip_suffix("/hook").unwrap();
    let apply = async |toml: String| {
        completed(
            r.alice
                .call::<ops::ConfigSet>(&rtk_api::dto::ConfigDocument { toml })
                .await
                .reply,
        );
    };
    apply(format!(
        "{}\ndenied_origins = [\"{origin}\"]",
        config.replace("https://example.org", origin)
    ))
    .await;
    assert_eq!(
        outcome(r.alice.call::<ops::WebhookRegister>(&request).await.reply),
        Outcome::PolicyDenied
    );
    apply(config.replace("https://example.org", origin)).await;
    let view = approved(&r, &request).await;
    r.prove(&view).await;
    r.says("allowed again", |_| {}).await;
    r.sink.wait_for(1, PATIENCE).await;
    r.close().await;
}
