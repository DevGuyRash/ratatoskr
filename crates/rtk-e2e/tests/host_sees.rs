//! PRD §3.3: what the host never sees of a sealed space. Two endpoints use every sealed field
//! against the broker program. The test keeps each frame that leaves them for the broker, and reads
//! afterwards what the broker stored.
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/broker_pki.rs"]
mod pki;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
mod support;

use common::{Backend, Env, Stores, WAIT, write_config_for};
use rtk_labels::inventory::{
    Destination, DestinationId, DestinationKind, EgressDeclaration, Placement,
};
use rtk_proto::{
    Audience, ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject, Frame,
    FrameTransport, Payload, PrincipalKind, SendMessage, TextPayload, TransportError,
};
use rtk_sdk::{
    BrokerClient, CallResult, Compose, Connector, EffectOutcome, EffectPermit, EffectRunner,
    ExternalDeclaration, ExternalResponse, ExternalSystem, LookupAnswer, ReplyState, RequestSpec,
    SessionBatch, SpaceKind, WssConnector, WssTransport,
};
use rtk_testkit::canary::{Canary, CanaryScanner};
use rtk_types::{DurationMs, Generation, MessageRef, PrincipalId, WakeLevel};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// What the broker got: every frame, and the messages in them.
#[derive(Default)]
struct Received {
    frames: Vec<Vec<u8>>,
    messages: Vec<SendMessage>,
}

/// A connection to the broker that keeps what is sent over it, as the broker has it after TLS.
struct Recorded<T>(T, Arc<Mutex<Received>>);

impl Connector for Recorded<WssConnector> {
    type Transport = Recorded<WssTransport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (wire, exporter) = self.0.connect().await?;
        Ok((Recorded(wire, self.1.clone()), exporter))
    }
}

impl FrameTransport for Recorded<WssTransport> {
    fn max_frame_len(&self) -> usize {
        self.0.max_frame_len()
    }
    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        {
            let mut received = self.1.lock().unwrap();
            received.frames.push(rtk_codec::to_vec(&frame).unwrap());
            if SessionBatch::is(&frame) {
                let batch = SessionBatch::open(&frame).unwrap().statement;
                let sent = batch.frames.iter().filter_map(|frame| frame.open().ok());
                received.messages.extend(sent);
            }
        }
        self.0.send(frame).await
    }
    async fn recv(&mut self) -> Result<Frame, TransportError> {
        self.0.recv().await
    }
}

/// An external system whose answer nobody but the members may read.
struct Billing {
    target: String,
    answer: String,
    asked: Mutex<Vec<u8>>,
}

impl ExternalSystem for Billing {
    fn declaration(&self) -> ExternalDeclaration {
        ExternalDeclaration {
            durable_external_keys: true,
            external_lookup: true,
            external_retention: DurationMs::from_days(30),
            duplicate_tolerant: false,
        }
    }
    fn target(&self) -> &str {
        &self.target
    }
    async fn call(&self, _: &EffectPermit, _: &str, args: &[u8]) -> CallResult {
        *self.asked.lock().unwrap() = args.to_vec();
        CallResult::Done(ExternalResponse {
            status: Some(200),
            body: self.answer.clone().into_bytes(),
        })
    }
    async fn lookup(&self, _: &EffectPermit) -> LookupAnswer {
        LookupAnswer::NotFound
    }
}

/// One value per sealed field, and what each stands for.
#[derive(Default)]
struct Planted(Vec<(&'static str, Vec<u8>)>);

impl Planted {
    fn text(&mut self, field: &'static str) -> String {
        let canary = Canary::generate(&mut rand_core::OsRng);
        self.0.push((field, canary.value().to_vec()));
        String::from_utf8(canary.value().to_vec()).unwrap()
    }
    fn scanner(&self) -> CanaryScanner {
        let values = self.0.iter();
        CanaryScanner::new(values.map(|(_, value)| Canary::new(value.clone()).unwrap())).unwrap()
    }
    fn fields(&self, found: Vec<rtk_testkit::canary::Leak>) -> BTreeSet<&'static str> {
        found.iter().map(|leak| self.0[leak.canary.0].0).collect()
    }
}

/// Call `look` for every file below `path`; sockets hold nothing.
fn files(path: &Path, look: &mut impl FnMut(&Path)) {
    for entry in std::fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            files(&entry.path(), look);
        } else if kind.is_file() {
            look(&entry.path());
        }
    }
}

fn holds(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

/// Whether `bytes` name `id`, in the form that every record gives it.
fn names(bytes: &[u8], id: &impl serde::Serialize) -> bool {
    holds(bytes, &rtk_codec::to_vec(id).unwrap())
}

async fn the_host_never_sees_sealed_fields(backend: Backend) {
    let env = Env::new(backend).await.expect("PostgreSQL is required");
    let (pki, anchor) = pki::broker_pki(&env);
    let mut planted = Planted::default();

    // A rule of Alice's consent manifest names somebody she blocks.
    let blocked = PrincipalId::from_bytes(common::random16());
    planted
        .0
        .push(("a consent rule", blocked.to_string().into_bytes()));
    let rule = ConsentRule::new(
        ConsentSubject::Principal(blocked),
        ConsentAction::Contact,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    )
    .unwrap();
    let alice = sdk::Member::enroll_with_rule(&pki, 9301, PrincipalKind::Human, rule).await;
    let bob = sdk::Member::enroll(&pki, 9302, PrincipalKind::Human).await;
    sdk::introduce(&alice, &bob).await;

    let state = env.path("broker");
    std::fs::create_dir_all(&state).unwrap();
    support::private(&state.join("broker.seed"), &env.seed);
    for (index, facts) in [&alice.facts, &bob.facts].into_iter().enumerate() {
        let entry = rtk_kt::KtEntry {
            principal: facts.credential.statement.principal_id,
            devices: vec![facts.chain[0].certificate.statement.clone()],
            custodian_keys: Vec::new(),
            controller_set: facts.credential.statement.controller_set.clone(),
            credentials: vec![facts.credential.statement.clone()],
            attributes: Vec::new(),
        };
        let path = state.join(format!("kt-bootstrap-{index}.rce"));
        std::fs::write(path, rtk_codec::to_vec(&entry).unwrap()).unwrap();
    }
    let config = write_config_for(&env, &state, &Stores::main(&env), &[&anchor], "");
    let (server, address, mode) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let network = sdk::loopback_network(&env.ca, pki.clock.clone(), &[address.port()]);
    let received = Arc::new(Mutex::new(Received::default()));
    let connect = |member: &sdk::Member| {
        BrokerClient::start_bootstrap(
            member.endpoint.clone(),
            Recorded(pki::connector(network.clone(), address), received.clone()),
        )
    };
    for member in [&alice, &bob] {
        member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    }
    let (a, b) = (connect(&alice), connect(&bob));
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    alice.endpoint.publish_space(&a, space).await.unwrap();
    a.flush();
    b.flush();
    sdk::join(&pki, &alice, &a, &bob, space).await;
    sdk::confirm_growth(&alice, space).await;
    let main = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let arrived = async |member: &sdk::Member, message: MessageRef| {
        sdk::eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().cursor >= message.seq
        })
        .await;
    };

    // A message with an attachment.
    let body = planted.text("a message body");
    let name = planted.text("an attachment's name");
    let file = planted.text("an attachment's content");
    let prepared = alice
        .endpoint
        .prepare_attachment(
            space,
            std::io::Cursor::new(file.clone().into_bytes()),
            name.clone(),
            "text/plain".into(),
            1024,
            &a,
        )
        .await
        .unwrap();
    let mut compose = Compose::new(
        space,
        main,
        Payload::Text(TextPayload {
            text: format!("quoted words {body}"),
            supersedes: None,
        }),
    );
    compose.attachments.push(prepared);
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let first = alice.endpoint.sent_ref(id).await.unwrap();
    arrived(&bob, first).await;
    let seen = bob.endpoint.visible_message(first).await.unwrap();
    assert!(matches!(&seen.payload, Payload::Text(text) if text.text.ends_with(&body)));
    assert_eq!(seen.attachments[0].1.name, name);
    let read = bob.endpoint.read_attachment(first, 0, 1024, &b).await;
    assert_eq!(read.unwrap().as_slice(), file.as_bytes());

    // Bob answers it with an excerpt, and Alice mentions Bob and gives him a locator.
    let answer = planted.text("a reply's body");
    let id = bob
        .endpoint
        .reply(first, main, answer, Some(body.clone()))
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    let reply = bob.endpoint.sent_ref(id).await.unwrap();
    arrived(&alice, reply).await;
    assert!(matches!(
        alice.endpoint.reply_state(reply).await.unwrap(),
        ReplyState::Resolved(Some(_))
    ));
    let (id, _) = alice
        .endpoint
        .send_mentions(
            space,
            main,
            "Bob, see above".into(),
            vec![(bob.principal, 0, 3)],
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let mention = alice.endpoint.sent_ref(id).await.unwrap();
    arrived(&bob, mention).await;
    let inbox = bob.endpoint.inbox_entry(mention).await.unwrap().unwrap();
    assert!(inbox.mentioned);

    // A thread's title, a register, the published consent and an egress declaration.
    let title = planted.text("a thread's title");
    let thread = alice
        .endpoint
        .create_thread(space, title.clone())
        .await
        .unwrap();
    let register = planted.text("a register's name");
    let value = planted.text("a register's value");
    let id = alice
        .endpoint
        .write_register(
            space,
            main,
            register.clone(),
            value.clone().into_bytes(),
            None,
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let id = alice.endpoint.publish_contact_consent(space).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let mut destination = Destination {
        id: DestinationId([0; 16]),
        name: planted.text("a destination a member declared"),
        kind: DestinationKind::ModelProvider {
            fallback: false,
            speech_or_realtime: false,
        },
        placement: Placement::EndpointLocal,
    };
    destination.id = destination.expected_id().unwrap();
    let info = alice.endpoint.space_info(space).await.unwrap();
    let declaration = EgressDeclaration {
        space,
        member: alice.principal,
        device: alice.device,
        policy_generation: info.policy_generation,
        issued_at: alice.endpoint.now(),
        refresh_interval: DurationMs::from_days(1),
        destinations: vec![destination],
        persists_plaintext_to_disk: true,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: Vec::new(),
        unknown_paths: Vec::new(),
    };
    let id = alice
        .endpoint
        .publish_egress_declaration(declaration, None)
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let declared = alice.endpoint.sent_ref(id).await.unwrap();
    arrived(&bob, declared).await;
    let titled = bob.endpoint.thread_title(space, thread).await.unwrap();
    assert_eq!(titled, Some(title));
    let held = bob.endpoint.register(space, register).await.unwrap();
    assert_eq!(held.unwrap().value, value.as_bytes());

    // Bob carries out a request of Alice's: its arguments, where it went and what came back.
    let args = planted.text("a request's arguments");
    let right = rtk_policy::Right::new(sdk::CHARGE_E2).unwrap();
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            BTreeSet::from([right]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread: main,
            op: sdk::CHARGE_E2.into(),
            args: rtk_codec::to_vec(&args).unwrap(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: BTreeSet::from([bob.principal]),
        })
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let asked = alice.endpoint.sent_ref(id).await.unwrap();
    arrived(&bob, asked).await;
    let runner = EffectRunner::new(bob.endpoint.clone());
    runner
        .claim(&b, space, request, Generation(1))
        .await
        .unwrap();
    let billing = Billing {
        target: planted.text("where an effect went"),
        answer: planted.text("the details of an outcome"),
        asked: Mutex::default(),
    };
    let done = runner.run(&b, space, request, &billing).await.unwrap();
    let EffectOutcome::Done { result, .. } = done else {
        panic!("the effect did not happen: {done:?}");
    };
    assert!(holds(&billing.asked.lock().unwrap(), args.as_bytes()));
    arrived(&alice, result).await;

    // A locator said where the host reads along (§6.12).
    let locator = alice.endpoint.create_locator(first).await.unwrap();
    let forum = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Forum),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    alice.endpoint.publish_space(&a, forum).await.unwrap();
    a.flush();
    let info = alice.endpoint.space_info(forum).await.unwrap();
    let text = Payload::Text(TextPayload {
        text: locator.clone(),
        supersedes: None,
    });
    let post = Compose::new(forum, info.main_thread, text);
    let id = alice.endpoint.send(post).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let post = alice.endpoint.sent_ref(id).await.unwrap();

    // The header policy must not copy an endpoint-only right onto the wire.
    let private =
        rtk_policy::Right::new(format!("ext:{}", planted.text("an extension right"))).unwrap();
    let id = alice
        .endpoint
        .extend_authority(&a, space, alice.principal, [private.clone()].into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let granted = alice
        .endpoint
        .authority_view(space, alice.principal)
        .await
        .unwrap();
    assert!(granted.rights.contains(&private));
    a.close().await;
    b.close().await;

    // What the broker got. The space ID shows that both looks would find something.
    let scanner = planted.scanner();
    let visible = CanaryScanner::new([Canary::new(space.to_string()).unwrap()]).unwrap();
    let received = received.lock().unwrap();
    let mut control = 0;
    let mut leaked = BTreeSet::new();
    for frame in &received.frames {
        leaked.extend(planted.fields(scanner.scan(frame)));
        control += visible.scan(frame).len();
    }
    assert!(control > 0, "the recorder saw the public header");
    assert!(leaked.is_empty(), "the host receives {leaked:?}");
    // A reply's target and a mention would be seen as such only in the message that carries them.
    let sent = |message: MessageRef| {
        let mut sent = received
            .messages
            .iter()
            .filter(|sent| sent.header.digest().unwrap() == message.header_digest);
        rtk_codec::to_vec(sent.next().expect("the recorder saw this message")).unwrap()
    };
    assert!(names(&sent(reply), &space) && names(&sent(mention), &space));
    assert!(
        !names(&sent(reply), &first.header_digest),
        "the host sees what a reply answers"
    );
    assert!(
        !names(&sent(mention), &bob.principal),
        "the host sees whom a message mentions"
    );
    // The host reads the locator, and neither it nor the post around it says where it leads.
    let post = sent(post);
    assert!(holds(&post, locator.as_bytes()), "the host reads the post");
    let sealed = rtk_links::locator::parse(&locator).unwrap().sealed;
    for bytes in [&post, &sealed] {
        assert!(
            !names(bytes, &space) && !names(bytes, &first.header_digest),
            "the host sees where a locator leads"
        );
    }

    // What it keeps: its databases, its state and what it printed, once it has stopped.
    drop(server);
    let mut roots = vec![env.dir.path().to_path_buf()];
    if let Some(pg) = &env.pg {
        roots.push(pg.cluster.primary().data_dir().to_path_buf());
    }
    let mut control = 0;
    for root in roots {
        files(&root, &mut |file| {
            leaked.extend(planted.fields(scanner.scan_file(file).unwrap()));
            control += visible.scan_file(file).unwrap().len();
        });
    }
    assert!(control > 0, "the scan read the broker's stores");
    assert!(leaked.is_empty(), "the host keeps {leaked:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_host_never_sees_sealed_fields_sqlite() {
    the_host_never_sees_sealed_fields(Backend::Sqlite).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_host_never_sees_sealed_fields_postgres() {
    the_host_never_sees_sealed_fields(Backend::Postgres).await;
}
