//! PRD §3.3. Inspect attempted SDK submissions, logical stores and surviving files and output.
#![cfg(unix)]
#[path = "support/broker_rows.rs"]
mod broker_rows;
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
use zeroize::Zeroizing;

/// SDK submissions before transport, including retries.
#[derive(Default)]
struct Received {
    frames: Vec<Vec<u8>>,
    messages: Vec<(usize, SendMessage)>,
    chunks: Vec<Vec<u8>>,
    attempts: Vec<rtk_proto::AttemptAppend>,
}

/// A connection to the broker that keeps what is sent over it, before WSS processing.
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
                let index = received.frames.len() - 1;
                for inner in batch.frames {
                    if inner.is::<SendMessage>() {
                        received.messages.push((index, inner.open().unwrap()));
                    } else if inner.is::<rtk_broker::blob::BlobPut>() {
                        received
                            .chunks
                            .push(inner.open::<rtk_broker::blob::BlobPut>().unwrap().chunk);
                    } else if inner.is::<rtk_proto::AttemptAppend>() {
                        received.attempts.push(inner.open().unwrap());
                    }
                }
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
    target_used: std::sync::atomic::AtomicBool,
    attempt: Mutex<Option<rtk_types::AttemptId>>,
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
        self.target_used
            .store(true, std::sync::atomic::Ordering::Relaxed);
        &self.target
    }
    async fn call(&self, permit: &EffectPermit, _: &str, args: &[u8]) -> CallResult {
        assert!(self.target_used.load(std::sync::atomic::Ordering::Relaxed));
        *self.attempt.lock().unwrap() = Some(permit.attempt);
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
struct Planted(Vec<(&'static str, Zeroizing<Vec<u8>>)>);

impl Planted {
    fn text(&mut self, field: &'static str) -> String {
        let canary = Canary::generate(&mut rand_core::OsRng);
        self.0
            .push((field, Zeroizing::new(canary.value().to_vec())));
        String::from_utf8(canary.value().to_vec()).unwrap()
    }
    fn scanner(&self) -> CanaryScanner {
        let values = self.0.iter();
        CanaryScanner::new(values.map(|(_, value)| Canary::new(value.to_vec()).unwrap())).unwrap()
    }
    fn fields(&self, found: Vec<rtk_testkit::canary::Leak>) -> BTreeSet<&'static str> {
        found.iter().map(|leak| self.0[leak.canary.0].0).collect()
    }
}

/// AT-A1. OpenMLS discards the intermediate epoch secret. Inspect the
/// member fixture's actual retained epoch derivatives, including the exporter.
/// Keep this storage-format hook entirely outside the shipped programs.
fn epoch(member: &sdk::Member, space: rtk_types::SpaceId, field: &str) -> Zeroizing<Vec<u8>> {
    let db = rusqlite::Connection::open_with_flags(
        &member.db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let path = format!("$.{field}.secret.value.vec");
    let group = serde_json::to_string(space.as_bytes()).unwrap();
    let bytes: String = db
        .query_row(
            "SELECT json_extract(CAST(v AS TEXT), ?1) FROM mls_kv
         WHERE json_extract(CAST(k AS TEXT), '$[2]') = 'epoch'
         AND json_extract(CAST(k AS TEXT), '$[3].value.vec') = ?2",
            [path, group],
            |row| row.get(0),
        )
        .unwrap();
    let encoded = Zeroizing::new(bytes);
    let key = Zeroizing::new(serde_json::from_str::<Vec<u8>>(&encoded).unwrap());
    assert_eq!(key.len(), 32);
    key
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

/// The display spelling occurs both in RCE string fields and in text output.
fn names(bytes: &[u8], id: &impl std::fmt::Display) -> bool {
    holds(bytes, id.to_string().as_bytes())
}

async fn the_host_never_sees_sealed_fields(backend: Backend) {
    let mut env = Env::new(backend).await.expect("PostgreSQL is required");
    let (pki, anchor) = pki::broker_pki(&env);
    let mut planted = Planted::default();

    // A rule of Alice's consent manifest names a contact whose requests need approval.
    let contact = PrincipalId::from_bytes(common::random16());
    planted.0.push((
        "a consent rule",
        Zeroizing::new(contact.to_string().into_bytes()),
    ));
    planted.0.push((
        "binary contact",
        Zeroizing::new(contact.as_bytes().to_vec()),
    ));
    let rule = ConsentRule::new(
        ConsentSubject::Principal(contact),
        ConsentAction::Contact,
        ConsentDecision::Ask,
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
    let carol = sdk::Member::enroll(&pki, 9303, PrincipalKind::Human).await;
    sdk::introduce(&alice, &bob).await;
    sdk::introduce(&alice, &carol).await;
    sdk::introduce(&bob, &carol).await;

    let state = env.path("broker");
    std::fs::create_dir_all(&state).unwrap();
    support::private(&state.join("broker.seed"), &env.seed);
    for (index, facts) in [&alice.facts, &bob.facts, &carol.facts]
        .into_iter()
        .enumerate()
    {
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
    let (mut server, address, mode) =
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
    for member in [&alice, &bob, &carol] {
        member.endpoint.apply_feeds(pki.feeds(3)).await.unwrap();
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
    let quote = planted.text("a managed excerpt");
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
            text: format!("{quote} {body}"),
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
        .reply(first, main, answer.clone(), Some(quote.clone()))
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    let reply = bob.endpoint.sent_ref(id).await.unwrap();
    arrived(&alice, reply).await;
    alice
        .endpoint
        .apply_burn_feed(space, Vec::new(), pki.burn_head(space, reply.seq))
        .await
        .unwrap();
    let response = alice.endpoint.visible_message(reply).await.unwrap();
    assert_eq!(response.reply_to, Some(first));
    assert!(matches!(response.payload, Payload::Text(text) if text.text == answer));
    assert!(matches!(
        alice.endpoint.reply_state(reply).await.unwrap(),
        ReplyState::Resolved(Some(rtk_sdk::Quoted::Verified(text))) if text == quote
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
    let consent = alice.endpoint.sent_ref(id).await.unwrap();
    arrived(&bob, consent).await;
    let control = bob.endpoint.visible_message(consent).await.unwrap();
    assert!(
        matches!(control.payload, Payload::Control(rtk_proto::ControlPayload::Domain {name,body})
        if name == "rtk-sdk.contact-consent" && names(&body, &contact))
    );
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
        destinations: vec![destination.clone()],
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
    assert!(
        bob.endpoint
            .gateway_inventories(space)
            .await
            .unwrap()
            .iter()
            .any(|item| item.declaration.statement.member == alice.principal
                && item
                    .declaration
                    .statement
                    .destinations
                    .contains(&destination))
    );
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
        target_used: Default::default(),
        attempt: Mutex::default(),
    };
    let done = runner.run(&b, space, request, &billing).await.unwrap();
    let EffectOutcome::Done { result, .. } = done else {
        panic!("the effect did not happen: {done:?}");
    };
    assert!(holds(&billing.asked.lock().unwrap(), args.as_bytes()));
    arrived(&alice, result).await;

    let outcome = alice.endpoint.visible_message(result).await.unwrap();
    assert!(
        matches!(outcome.payload, Payload::Result(value) if value.request == request && value.output == billing.answer.as_bytes())
    );

    // A locator said where the host reads along (§6.12).
    let locator = alice.endpoint.create_locator(first).await.unwrap();
    use rtk_sdk::LocatorResolution;
    let thread_link = alice
        .endpoint
        .create_thread_locator(space, thread)
        .await
        .unwrap();
    let space_link = alice.endpoint.create_space_locator(space).await.unwrap();
    let links = [locator, thread_link, space_link];
    for (link, expected) in links.iter().zip([
        LocatorResolution::Resolved(first),
        LocatorResolution::Thread { space, thread },
        LocatorResolution::Space(space),
    ]) {
        assert_eq!(
            bob.endpoint.resolve_locator(link.clone()).await.unwrap(),
            expected
        );
    }
    let locator = links.join(" ");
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
    let c = connect(&carol);
    c.connected(WAIT).await.unwrap();
    c.flush();
    let previous = epoch(&alice, space, "exporter_secret");
    sdk::join(&pki, &alice, &a, &carol, space).await;
    sdk::confirm_growth(&alice, space).await;
    let body = planted.text("three-member message");
    let message = Compose::new(
        space,
        main,
        Payload::Text(TextPayload {
            text: body.clone(),
            supersedes: None,
        }),
    );
    let id = alice.endpoint.send(message).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let sent = alice.endpoint.sent_ref(id).await.unwrap();
    for member in [&bob, &carol] {
        arrived(member, sent).await;
        let seen = member.endpoint.visible_message(sent).await.unwrap();
        assert!(matches!(seen.payload, Payload::Text(text) if text.text == body));
    }
    for field in [
        "exporter_secret",
        "init_secret",
        "external_secret",
        "resumption_psk",
        "epoch_authenticator",
    ] {
        let key = epoch(&alice, space, field);
        assert!(key == epoch(&bob, space, field) && key == epoch(&carol, space, field));
        assert!(key != previous);
        planted.0.push((
            field,
            Zeroizing::new(serde_json::to_vec(key.as_slice()).unwrap()),
        ));
        planted.0.push((field, key));
    }
    planted.0.push(("previous exporter", previous));
    c.close().await;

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

    server.signal(nix::sys::signal::Signal::SIGINT);
    assert!(server.wait().await.success());
    let received = std::mem::take(&mut *received.lock().unwrap());
    let scanner = planted.scanner();
    let inspect = |sink: &str, bytes: &[u8]| {
        let leaked = planted.fields(scanner.scan(bytes));
        assert!(leaked.is_empty(), "{sink} contains {leaked:?}");
    };
    for frame in &received.frames {
        inspect("SDK batch", frame);
    }
    let attempt = received
        .attempts
        .iter()
        .find_map(|append| match &append.event {
            rtk_proto::EvidenceEvent::Attempt(event)
                if append.space == space && event.record().statement.request_id == request =>
            {
                Some(event.record())
            }
            _ => None,
        })
        .expect("submitted billing attempt");
    assert_eq!(attempt.statement.executor, bob.device);
    assert_eq!(
        Some(attempt.statement.attempt_id),
        *billing.attempt.lock().unwrap()
    );
    let attempt_bytes = rtk_codec::to_vec(attempt).unwrap();
    inspect("attempt", &attempt_bytes);
    let checks = [
        first, reply, mention, consent, declared, asked, result, post,
    ];
    let mut headers = Vec::new();
    for message in checks {
        let mut header = None;
        for (index, sent) in &received.messages {
            if sent.header.digest().unwrap() == message.header_digest {
                let bytes = rtk_codec::to_vec(&sent.header).unwrap();
                assert!(holds(&received.frames[*index], &bytes));
                header = Some(bytes);
            }
        }
        headers.push(header.expect("submitted message"));
    }
    // Delivery records may identify a subscriber alongside a digest even for an
    // unmentioned post. Require the same observation for the ordinary first post.
    let mut recipients = [BTreeSet::new(), BTreeSet::new()];
    let mut associations = |sink: &str, bytes: &[u8]| {
        let identifies = |index: usize| {
            holds(bytes, &headers[index])
                || names(bytes, &checks[index].header_digest)
                || holds(bytes, checks[index].header_digest.as_bytes())
        };
        if identifies(1) {
            assert!(
                !names(bytes, &first.header_digest)
                    && !holds(bytes, first.header_digest.as_bytes()),
                "reply names its target"
            );
        }
        if names(bytes, &bob.principal) || holds(bytes, bob.principal.as_bytes()) {
            for (slot, index) in [0, 2].into_iter().enumerate() {
                if identifies(index) {
                    assert!(
                        !holds(bytes, &headers[index]) && !holds(bytes, b"mention"),
                        "{sink} names a mention recipient beside a message"
                    );
                    recipients[slot].insert(sink.to_owned());
                }
            }
        }
        if identifies(7) || holds(bytes, locator.as_bytes()) {
            assert!(
                !names(bytes, &space)
                    && !names(bytes, &thread)
                    && !names(bytes, &first.header_digest)
                    && !holds(bytes, first.header_digest.as_bytes()),
                "post names a locator target"
            );
        }
    };
    for frame in &received.frames {
        associations("batch", frame);
    }
    assert!(
        received
            .frames
            .iter()
            .any(|frame| holds(frame, locator.as_bytes()))
    );
    for link in links {
        let sealed = rtk_links::locator::parse(&link).unwrap().sealed;
        assert!(
            !names(&sealed, &space)
                && !names(&sealed, &thread)
                && !names(&sealed, &first.header_digest)
        );
    }

    let mut stored = BTreeSet::new();
    let mut evidence = false;
    let evidence_store = Stores::main(&env).evidence;
    broker_rows::inspect(&env, space, |store, table, row| {
        for value in row {
            inspect(table, value);
            if table == "journal_entries" && store == evidence_store && holds(value, &attempt_bytes)
            {
                evidence = true;
            }
        }
        if table == "space_log"
            && let rtk_broker::wire::LogRecord::Message(record) =
                rtk_broker::wire::LogRecord::decode(&row[4]).unwrap()
        {
            for (i, message) in checks.iter().enumerate() {
                if record.header.digest().unwrap() == message.header_digest {
                    assert!(received.messages.iter().any(|(_, sent)|
                        sent.header == record.header && sent.mls == record.mls));
                    stored.insert(i);
                }
            }
        }
        associations(table, &row.concat());
    })
    .await;
    assert_eq!(stored.len(), checks.len(), "stored headers {stored:?}");
    assert!(evidence, "the evidence journal has the submitted attempt");
    let stdout = server.stdout();
    assert!(holds(&stdout, b"rtk-broker listening on "));
    for (stream, capture) in [("stdout", stdout), ("stderr", server.stderr())] {
        inspect(stream, &capture);
        for line in capture.split(|byte| *byte == b'\n') {
            associations(stream, line);
        }
    }
    assert_eq!(recipients[0], recipients[1], "subscriber beside digest");
    assert!(!received.chunks.is_empty());
    for chunk in &received.chunks {
        let mut seen = false;
        files(&state.join("blobs"), &mut |file| {
            let bytes = std::fs::read(file).unwrap();
            inspect("blob", &bytes);
            seen |= &bytes == chunk;
        });
        assert!(seen, "stored the uploaded ciphertext");
    }
    let mut roots = vec![env.dir.path().to_path_buf()];
    if let Some(pg) = &mut env.pg {
        pg.cluster.stop("primary").await;
        roots.push(pg.cluster.primary().data_dir().to_path_buf());
    }
    for root in roots {
        files(&root, &mut |file| {
            inspect("path", file.as_os_str().as_encoded_bytes());
            let hits = planted.fields(scanner.scan_file(file).unwrap());
            assert!(hits.is_empty(), "{file:?} contains {hits:?}");
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_host_never_sees_sealed_fields_sqlite() {
    the_host_never_sees_sealed_fields(Backend::Sqlite).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_host_never_sees_sealed_fields_postgres() {
    the_host_never_sees_sealed_fields(Backend::Postgres).await;
}
