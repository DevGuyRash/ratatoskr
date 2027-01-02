#![cfg(all(unix, feature = "email", feature = "slack", feature = "github"))]
//! The email bridge as a member endpoint against a real broker (PRD §17.6 email, mirror mode):
//! an opted-in author's message is mailed once to the conversation partner, a stranger's mail is
//! read through the custodian's mailbox use and sealed into the space as bridge-asserted data
//! once, and the bridge's own mail never comes back.
#[cfg(feature = "openpgp")]
#[path = "support/certificates.rs"]
mod certificates;
#[path = "support/deployment.rs"]
mod deployment;
#[path = "support/enrollment.rs"]
mod enrollment;
#[cfg(feature = "openpgp")]
#[path = "support/mail.rs"]
mod mail;
#[path = "support/platform.rs"]
mod platform;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[path = "support/world.rs"]
mod world;
use rtk_bridges::{
    Platform,
    inbound::InboundReport,
    mirror::MirrorReport,
    outbound::operation_descriptors,
    transport::{BoundUseAuthorizer, CustodianInbound, CustodianPlatform, Gate},
};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_custodian::{
    adapter::platform::{Profile, Request},
    protocol::{GateAnswer, GateCall, GateFacts, UseAnswer, UseCall},
};
use rtk_proto::{Signed, UseRequest, UseResult};
use rtk_types::{EnforcementClass, Outcome, RequestId, SecretHandleId, SpaceId, Timestamp};
use std::sync::{Arc, Mutex};
use world::{NoFiles, SERIAL, Scenario};

/// The custodian's IMAP side as the bridge sees it: the mailbox's mails by UID, handed out in
/// order after the UID the bridge last committed.
struct Mailbox {
    mails: Mutex<Vec<(u32, String)>>,
    reads: Mutex<Vec<u32>>,
    /// The number the server gives the mailbox itself; 0 stands for the first, 42.
    renumbered: std::sync::atomic::AtomicU32,
    /// The custodian refuses, because what it knows of its own standing is out of date.
    behind: std::sync::atomic::AtomicBool,
}
impl Gate for Mailbox {
    async fn call(&self, call: GateCall) -> rtk_bridges::Result<GateAnswer> {
        let GateCall::Use(call) = call else {
            panic!("a mailbox read is a bound use");
        };
        let Request::Mailbox {
            mailbox,
            after_uid,
            uid_validity,
            idle,
        } = Request::decode(call.content.as_ref().unwrap()).unwrap()
        else {
            panic!("a mailbox read");
        };
        assert_eq!(mailbox, "INBOX");
        assert!(idle, "the server is asked to say when mail arrives");
        use std::sync::atomic::Ordering::SeqCst;
        if self.behind.load(SeqCst) {
            return Ok(GateAnswer::Refused(Outcome::PolicyInputStale));
        }
        let number = match self.renumbered.load(SeqCst) {
            0 => 42,
            number => number,
        };
        let anew = uid_validity.is_some_and(|known| known != number);
        self.reads.lock().unwrap().push(after_uid);
        let next = self
            .mails
            .lock()
            .unwrap()
            .iter()
            .find(|(uid, _)| !anew && *uid > after_uid)
            .cloned();
        let body = match next {
            Some((uid, mime)) => serde_json::json!({
                "uid": uid,
                "uid_validity": number,
                "mail": data_encoding::BASE64.encode(mime.as_bytes()),
            }),
            None => {
                serde_json::json!({"uid": after_uid, "uid_validity": number, "mail": null})
            }
        };
        let output = serde_json::to_vec(&serde_json::json!({
            "status": 200,
            "body": data_encoding::BASE64.encode(&serde_json::to_vec(&body).unwrap()),
        }))
        .unwrap();
        Ok(GateAnswer::Use(UseAnswer {
            result: UseResult::Done {
                output,
                echo_detected: false,
                ledger_ordinal: 1,
            },
            ledger: None,
            reserve: None,
            retry_ready: false,
            before_call: false,
        }))
    }
}

/// Authorizes each bound use as the endpoint would: a passport for the exact request.
struct Authorizer(SigningKey);
impl BoundUseAuthorizer for Authorizer {
    async fn authorize_bound(
        &self,
        handle: SecretHandleId,
        profile: &Profile,
        request: &Request,
        _: Option<&rtk_sdk::EffectPermit>,
    ) -> rtk_bridges::Result<UseCall> {
        let name = format!("bound:bridge-platform:{}", request.operation());
        Ok(UseCall {
            passport: Signed::sign(
                UseRequest {
                    handle,
                    use_name: name.clone(),
                    parameters: rtk_codec::to_vec(&profile.parameters(request).unwrap()).unwrap(),
                    space: SpaceId::from_bytes([1; 16]),
                    request_id: RequestId::from_bytes([2; 16]),
                    effect: rtk_proto::UseEffect::Internal,
                    clause: name,
                    nonce: [6; 32],
                    cell_key: self.0.verifying_key(),
                    attestation: vec![],
                    on_behalf_of: None,
                },
                &self.0,
            )
            .unwrap(),
            token: vec![],
            facts: GateFacts {
                model_reservation: None,
                caller_is_agent: false,
                enforcement: EnforcementClass::X1,
                authority_allowed: true,
                approvals_satisfied: true,
                andon_clear: true,
                revoked: vec![],
                revocation_as_of: Timestamp::from_millis(1000),
                grant: None,
                confirmed: None,
            },
            content: Some(request.encode().unwrap().into()),
            register: None,
            attempt: None,
            taken_in: None,
        })
    }
}

impl world::Scenario {
    /// Every mail the fake server accepted: sender, recipient and the text the client shows.
    /// The MIME of every mail the bridge sent, as the mail provider received it.
    fn raw_mails(&self) -> Vec<Vec<u8>> {
        self.fake
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.path == "/smtp/send")
            .map(|seen| {
                let json: serde_json::Value = serde_json::from_slice(&seen.body).unwrap();
                data_encoding::BASE64
                    .decode(json["mime"].as_str().unwrap().as_bytes())
                    .unwrap()
            })
            .collect()
    }
    fn mails(&self) -> Vec<(String, String, String)> {
        self.fake
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.path == "/smtp/send")
            .map(|seen| {
                let json: serde_json::Value = serde_json::from_slice(&seen.body).unwrap();
                let mime = data_encoding::BASE64
                    .decode(json["mime"].as_str().unwrap().as_bytes())
                    .unwrap();
                let received = rtk_bridges::email::ReceivedMail::parse(&mime).unwrap();
                (
                    json["from"].as_str().unwrap().to_owned(),
                    json["to"].as_str().unwrap().to_owned(),
                    received.text,
                )
            })
            .collect()
    }
}

struct Shared(Arc<Mailbox>);
impl Gate for Shared {
    async fn call(&self, call: GateCall) -> rtk_bridges::Result<GateAnswer> {
        self.0.call(call).await
    }
}
/// The bridge's view of `mailbox` through its custodian.
fn reading(s: &Scenario, mailbox: &Arc<Mailbox>) -> CustodianInbound<Authorizer, Shared> {
    let transport = Arc::new(CustodianPlatform::with_gate(
        Shared(mailbox.clone()),
        rtk_net::Origin::parse("imaps://mail.example.test").unwrap(),
        Profile {
            platform: "email".into(),
            account: "bridge@example.test".into(),
            gateway: "".into(),
            gateway_pin: [0; 32],
        },
        Authorizer(SigningKey::generate(
            &mut SeededRng::from_u64(8),
            KeyClass::Session,
        )),
    ));
    CustodianInbound {
        transport,
        credential: SecretHandleId::from_bytes([8; 16]),
        store: s.store.clone(),
        clock: Arc::new(rtk_env::SystemClock),
    }
}

/// Somebody who has only a mailbox starts a conversation by mail (PRD §17.6 "Start talking"). The
/// address on a mail proves nothing, so the bridge first writes to it, once a day at most, and goes
/// on when that mail is answered from there. What is then answered goes into that conversation, and
/// not into the space whose attachment reads the mailbox.
#[test]
fn a_conversation_starts_by_mail_once_its_author_answered_from_their_address() {
    world::on_large_stack(started_by_mail);
}
async fn started_by_mail() {
    use mailparse::MailHeaderMap;
    use rtk_bridges::{principal, service::Service, start, store::BridgeStore};
    let _serial = SERIAL.lock().await;
    let s = Scenario::on(Arc::new(rtk_env::SystemClock), Platform::Email).await;
    s.adopted().await;
    s.bridge_reads_the_log().await;
    let mailbox = Arc::new(Mailbox {
        mails: Mutex::default(),
        reads: Mutex::default(),
        renumbered: Default::default(),
        behind: Default::default(),
    });
    let service = Service {
        bridge: s.bridge.clone(),
        source: reading(&s, &mailbox),
        files: NoFiles,
        spaces: vec![s.served()],
        pair_template: s.world.pki.template(rtk_policy::SpaceTemplate::Team),
    };
    let dir = tempfile::tempdir().unwrap();
    let kept = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("member.db")).unwrap(),
        s.world.pki.pool.clone(),
    );
    let counterpart = async || {
        let bob = &s.bob.endpoint;
        principal::serve_pairs(bob, &s.b, &kept, s.space, s.member.principal)
            .await
            .unwrap()
    };
    let arrives = |mime: String| {
        let mut mails = mailbox.mails.lock().unwrap();
        let uid = u32::try_from(mails.len()).unwrap() + 1;
        mails.push((uid, mime));
    };
    let dan = "dan@example.test";
    // What the bridge has written to Dan: the text, and what an answer to it names.
    let told = || {
        let mails = s.mails().into_iter().zip(s.raw_mails());
        mails
            .filter(|((_, to, _), _)| to == dan)
            .map(|((_, _, text), mime)| {
                let parsed = mailparse::parse_mail(&mime).unwrap();
                let id = parsed.headers.get_first_value("Message-ID").unwrap();
                (text.trim_end().to_owned(), id)
            })
            .collect::<Vec<_>>()
    };
    let asks = |id: &str| {
        let request = format!("rtk talk {}", world::BOB_HANDLE);
        mail(dan, id, "please").replacen("Subject: hello", &format!("Subject: {request}"), 1)
    };
    let answers = |id: &str, to: &str, text: &str| {
        let subject = format!("In-Reply-To: {to}\r\nSubject:");
        mail(dan, id, text).replacen("Subject:", &subject, 1)
    };
    // Whoever writes in Dan's name has one mail a day sent to him, and nobody is invited.
    arrives(asks("one@mail.example.test"));
    arrives(asks("two@mail.example.test"));
    for _ in 0..3 {
        service.round().await;
    }
    let first = told();
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(first[0].0, rtk_bridges::email::PROVE);
    assert!(counterpart().await.offered.is_empty());
    // An absence notice answers by itself, and asks nothing.
    let request = format!("talk {}\r\n\r\n> as it was asked", world::BOB_HANDLE);
    let notice = answers("three@mail.example.test", &first[0].1, &request);
    arrives(notice.replacen("Subject:", "Auto-Submitted: auto-replied\r\nSubject:", 1));
    service.round().await;
    assert_eq!(told().len(), 1);
    // Dan answers, and the bridge says what it makes before Bob is asked.
    arrives(answers("four@mail.example.test", &first[0].1, &request));
    let opening = world::until(&s.member.endpoint, || async {
        service.round().await;
        told().get(1).cloned()
    })
    .await;
    assert!(
        opening
            .0
            .contains("The bridge operator and Email read everything here.")
            && opening.0.ends_with(start::NOT_IN_YET),
        "{opening:?}"
    );
    let pair = world::until(&s.bob.endpoint, || async {
        service.round().await;
        counterpart().await.joined.pop()
    })
    .await;
    let joined = world::until(&s.member.endpoint, || async {
        service.round().await;
        told().get(2).cloned()
    })
    .await;
    // The answer to that mail is said to Bob, and to nobody in the space the mailbox is read for.
    arrives(answers("five@mail.example.test", &joined.1, "hello Bob"));
    service.round().await;
    let bob = &s.bob.endpoint;
    let said = world::until(bob, || async {
        let heard = bob.history(pair).await.unwrap().into_iter();
        heard
            .map(|row| row.kind)
            .find(|kind| *kind == rtk_types::Kind::External)
    })
    .await;
    assert_eq!(said, rtk_types::Kind::External);
    assert!(s.bridged_messages().await.is_empty());
}

fn mail(from: &str, message_id: &str, text: &str) -> String {
    format!(
        "From: {from}\r\nTo: bridge@example.test\r\nSubject: hello\r\nMessage-ID: <{message_id}>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{text}"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_email_bridge_mails_an_opted_in_author_once_and_seals_a_strangers_mail_once() {
    // The world and the passes are large futures; they live on the heap.
    Box::pin(scenario()).await;
}

async fn scenario() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::on(Arc::new(rtk_env::SystemClock), Platform::Email).await;
    let registration = s.adopted().await;
    assert_eq!(registration.config().platform, Platform::Email);

    // Mirror: Bob opted in to this attachment, Carol did not.
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "the release notes are ready").await;
    s.says(&s.carol, &s.c, "carol never opted in").await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(
        report,
        MirrorReport {
            posted: 1,
            withheld: 1,
            ..Default::default()
        }
    );
    // What reached the mail server, as the recipient's client would read it.
    let sent = s.mails();
    assert_eq!(sent.len(), 2, "one message and one placeholder");
    assert!(
        sent.iter()
            .all(|(from, to, _)| from == "bridge@example.test" && to == "human@example.test"),
        "mail goes from the bridge's mailbox to the conversation partner it was provisioned with"
    );
    assert_eq!(
        sent.iter()
            .filter(|(_, _, text)| text.contains("the release notes are ready"))
            .count(),
        1
    );
    assert!(
        !sent
            .iter()
            .any(|(_, _, text)| text.contains("carol never opted in")),
        "an author who did not opt in is never mailed as content"
    );
    assert_eq!(
        s.bridge.mirror_pass(&registration).await.unwrap(),
        MirrorReport::default(),
        "nothing is mailed twice"
    );

    // Inbound: the mailbox holds a stranger's mail and then the bridge's own post coming back.
    let mailbox = Arc::new(Mailbox {
        mails: Mutex::new(vec![
            (
                1,
                mail(
                    "stranger@example.test",
                    "first@mail.example.test",
                    "hello from the mailbox",
                ),
            ),
            (
                2,
                mail(
                    "bridge@example.test",
                    "echo@ratatoskr.invalid",
                    "release notes are ready",
                ),
            ),
        ]),
        reads: Mutex::default(),
        renumbered: Default::default(),
        behind: Default::default(),
    });
    let source = reading(&s, &mailbox);
    let report = s
        .bridge
        .inbound_pass(&registration, &source, &NoFiles, &*s.m)
        .await
        .unwrap();
    assert_eq!(
        report,
        InboundReport {
            accepted: 1,
            dropped: vec![Outcome::PolicyDenied],
            deferred: None,
        },
        "the stranger's mail is sealed and the bridge's own mail is dropped"
    );
    let messages = s.bridged_messages_count(1).await;
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["text"], "hello from the mailbox");
    assert_eq!(
        messages[0]["trust"], "BridgeAsserted",
        "an unsigned From header proves nothing about a person"
    );
    // The mailbox position was committed past both mails: nothing is read twice.
    let again = s
        .bridge
        .inbound_pass(&registration, &source, &NoFiles, &*s.m)
        .await
        .unwrap();
    assert_eq!(again, InboundReport::default());
    // The first pass read from the start; the second resumed after the last committed UID.
    assert_eq!(*mailbox.reads.lock().unwrap(), [0, 1, 2, 2]);
    assert_eq!(s.bridged_messages().await.len(), 1);

    // A custodian that is behind says nothing about the mailbox: its position stays.
    use std::sync::atomic::Ordering::SeqCst;
    let pass = || {
        s.bridge
            .inbound_pass(&registration, &source, &NoFiles, &*s.m)
    };
    mailbox.behind.store(true, SeqCst);
    let behind = pass().await;
    assert!(
        !matches!(&behind, Ok(report) if report.deferred.is_none()),
        "{behind:?}"
    );
    mailbox.behind.store(false, SeqCst);
    mailbox.reads.lock().unwrap().clear();
    assert_eq!(pass().await.unwrap(), InboundReport::default());
    assert_eq!(*mailbox.reads.lock().unwrap(), [2]);

    // The server numbers the mailbox anew. It is read from its start, and what the space has
    // already is not sealed again. Mail the mailbox's own server took a day before the bridge was
    // attached was not sent to this space; the date the sender wrote says nothing about that.
    let taken = |ago: u64, id: &str, text: &str| {
        let at = rtk_env::Clock::now(&rtk_env::SystemClock).as_millis() / 1000 - ago;
        let at = time::OffsetDateTime::from_unix_timestamp(i64::try_from(at).unwrap()).unwrap();
        format!(
            "Received: from out.example.test by mail.example.test; {}\r\n{}",
            at.format(&time::format_description::well_known::Rfc2822)
                .unwrap(),
            mail("stranger@example.test", id, text)
        )
    };
    mailbox.renumbered.store(43, SeqCst);
    {
        let mut mails = mailbox.mails.lock().unwrap();
        let first = mails[0].1.clone();
        *mails = vec![
            (1, first),
            (2, taken(86_400, "old@mail.example.test", "from yesterday")),
            (3, taken(0, "new@mail.example.test", "from today")),
        ];
    }
    let mut dropped = Vec::new();
    for _ in 0..4 {
        let report = pass().await.unwrap();
        assert_eq!(report.deferred, None, "{report:?}");
        dropped.extend(report.dropped);
    }
    assert_eq!(dropped, [Outcome::PolicyDenied], "yesterday's mail alone");
    let texts: Vec<_> = s
        .bridged_messages_count(2)
        .await
        .iter()
        .map(|message| message["text"].as_str().unwrap().trim_end().to_owned())
        .collect();
    assert_eq!(texts, ["hello from the mailbox", "from today"]);

    // A thread of the space is a mail thread under its title, and an answer comes back into it.
    let bob = &s.bob.endpoint;
    let plan = bob.create_thread(s.space, "The plan".into()).await.unwrap();
    s.says_in(plan, &s.bob, &s.b, "first of the plan").await;
    s.says_in(plan, &s.bob, &s.b, "second of the plan").await;
    let before = s.raw_mails().len();
    assert_eq!(s.bridge.mirror_pass(&registration).await.unwrap().posted, 2);
    let field = |mime: &[u8], name: &str| {
        use mailparse::MailHeaderMap;
        let parsed = mailparse::parse_mail(mime).unwrap();
        parsed.headers.get_first_value(name)
    };
    let sent = &s.raw_mails()[before..];
    assert_eq!(sent.len(), 2);
    for mime in sent {
        assert_eq!(field(mime, "Subject").as_deref(), Some("The plan"));
    }
    let root = field(&sent[0], "Message-ID").unwrap();
    assert_eq!(field(&sent[0], "In-Reply-To"), None);
    for name in ["In-Reply-To", "References"] {
        assert_eq!(field(&sent[1], name).as_ref(), Some(&root), "{name}");
    }
    let answer = taken(0, "answer@mail.example.test", "an answer to the plan");
    let answer = answer.replacen("Subject:", &format!("In-Reply-To: {root}\r\nSubject:"), 1);
    mailbox.mails.lock().unwrap().push((4, answer));
    assert_eq!(pass().await.unwrap().accepted, 1);
    sdk::eventually(bob, || async {
        let heard = bob.history(s.space).await.unwrap();
        let heard = heard
            .iter()
            .filter(|row| row.kind == rtk_types::Kind::External && row.thread == plan);
        heard.count() == 1
    })
    .await;
}

/// The title and reply have different authors. Only the reply has fresh consent (§3.9, §12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_leaves_out_a_thread_title_when_its_authors_consent_is_too_old() {
    use mailparse::MailHeaderMap;
    use rtk_types::{DurationMs, Param, SecurityBounds, defaults::Value};

    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let s = Scenario::on(Arc::new(clock.clone()), Platform::Email).await;
    let registration = s.adopted().await;
    let mut bounds = SecurityBounds::default();
    bounds
        .set(
            Param::ConsentFreshness,
            Value::Duration(DurationMs::from_mins(1)),
        )
        .unwrap();
    s.member
        .endpoint
        .configure_security_bounds(bounds)
        .await
        .unwrap();
    s.opts_in(&s.alice, &s.a).await;
    let thread = s
        .alice
        .endpoint
        .create_thread(s.space, "Private title".into())
        .await
        .unwrap();
    for endpoint in [&s.bob.endpoint, &s.member.endpoint] {
        sdk::eventually(endpoint, || async {
            endpoint.thread_announcement(s.space, thread).await.is_ok()
        })
        .await;
    }
    s.pass_time(&clock, DurationMs::from_mins(2)).await;
    s.bob_opts_in().await;
    s.says_in(thread, &s.bob, &s.b, "public reply").await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(report.posted, 1, "{report:?}");
    let sent = s.raw_mails();
    let mail = mailparse::parse_mail(&sent[0]).unwrap();
    assert_eq!(
        mail.headers.get_first_value("Subject").as_deref(),
        Some("Ratatoskr message")
    );
}

/// Relay-sealed mail (PRD §17.6, §4.11): the attacher's certificate reaches the bridge in the
/// sealed announcement, the bridge encrypts each mirrored message to the key Alice's live
/// mail-encryption binding names in it, which she alone can read, and once that binding is
/// revoked nothing more is mailed and the pass reports why.
#[cfg(feature = "openpgp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_sealed_mail_is_readable_only_with_the_bound_key_and_stops_at_revocation() {
    Box::pin(relay_sealed()).await;
}

#[cfg(feature = "openpgp")]
async fn relay_sealed() {
    use pgp::{
        composed::Message,
        types::{KeyDetails, Password},
    };
    let _serial = SERIAL.lock().await;
    let mut rng = SeededRng::from_u64(23);
    let secret = mail::recipient_with_two_encryption_subkeys(&mut rng);
    let mut public = secret.to_public_key();
    certificates::certify_with_p256(&mut rng, &mut public);
    let primary = public.primary_key.fingerprint().as_bytes().to_vec();
    let bound = rtk_proto::KeyMaterial::OpenPgp {
        fingerprint: primary.clone(),
        primary,
    }
    .id()
    .unwrap()
    .0
    .to_vec();
    let s = Scenario::with_terms(
        Arc::new(rtk_env::SystemClock),
        Platform::Email,
        world::Terms {
            relay: Some((certificates::unknown_last_subkey(public), bound)),
            ..Default::default()
        },
    )
    .await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "sealed for the human").await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(report.posted, 1, "{report:?}");
    let raw = s.raw_mails();
    assert_eq!(raw.len(), 1);
    let wire = String::from_utf8(raw[0].clone()).unwrap();
    assert!(
        !wire.contains("sealed for the human"),
        "the provider sees ciphertext"
    );
    assert!(wire.contains("Subject: Encrypted message\r\n"));
    let opened = |wire: &str| {
        let start = wire.find("-----BEGIN PGP MESSAGE-----").unwrap();
        let end =
            wire.find("-----END PGP MESSAGE-----").unwrap() + "-----END PGP MESSAGE-----".len();
        let (message, _) =
            Message::from_armor(std::io::BufReader::new(&wire.as_bytes()[start..end])).unwrap();
        let mut decrypted = message.decrypt(&Password::empty(), &secret).unwrap();
        String::from_utf8(decrypted.as_data_vec().unwrap()).unwrap()
    };
    let inner = rtk_bridges::email::ReceivedMail::parse(opened(&wire).as_bytes()).unwrap();
    assert!(
        inner.text.contains("sealed for the human"),
        "{}",
        inner.text
    );
    // The title of a thread travels only inside, and the provider sees who answers whom.
    let bob = &s.bob.endpoint;
    let plan = bob.create_thread(s.space, "The plan".into()).await.unwrap();
    for text in ["one", "two"] {
        s.says_in(plan, &s.bob, &s.b, text).await;
    }
    assert_eq!(s.bridge.mirror_pass(&registration).await.unwrap().posted, 2);
    let titled = data_encoding::BASE64.encode(b"The plan");
    let raw = s.raw_mails();
    for (mail, answers) in raw[1..].iter().zip([false, true]) {
        let wire = String::from_utf8(mail.clone()).unwrap();
        assert!(!wire.contains(&titled) && !wire.contains("The plan"));
        assert_eq!(wire.contains("\r\nIn-Reply-To: <"), answers);
        assert!(opened(&wire).contains(&titled));
    }

    // Alice's binding is revoked in KT: the next pass mails nothing and says why.
    let mut facts = s.alice.facts.clone();
    let mut revoked = match facts.kt.last().unwrap().lookup.entry.attributes.first() {
        Some(rtk_kt::KtAttribute::ExternalKeyRole(binding)) => binding.clone(),
        _ => panic!("the binding Alice's authority published"),
    };
    let next = facts.kt.last().unwrap().lookup.head.size + 1;
    revoked.revoked_at = Some(next);
    let certificate = s
        .alice
        .endpoint
        .identity()
        .await
        .unwrap()
        .certificate
        .statement;
    facts.kt.push(s.world.pki.kt_with_attributes(
        certificate,
        vec![rtk_kt::KtAttribute::ExternalKeyRole(revoked)],
    ));
    s.member.endpoint.record_principal(facts).await.unwrap();
    s.says(&s.bob, &s.b, "after the revocation").await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(report.posted, 0);
    assert_eq!(report.deferred, Some(Outcome::NotFound));
    assert_eq!(s.raw_mails().len(), 3, "nothing more is mailed");
}

/// The same for somebody whose bound key is an S/MIME one (PRD §17.6, §4.11).
#[cfg(feature = "smime")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_sealed_mail_goes_to_a_bound_smime_key() {
    let _serial = SERIAL.lock().await;
    let key = rtk_testkit::smime::MailKey::new("alice@example.test");
    let bound = rtk_proto::KeyMaterial::X509 { spki: key.spki() };
    let bound = bound.id().unwrap().0.to_vec();
    let s = Scenario::with_terms(
        Arc::new(rtk_env::SystemClock),
        Platform::Email,
        world::Terms {
            relay: Some((key.certificate(), bound)),
            ..Default::default()
        },
    )
    .await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "sealed for the human").await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(report.posted, 1, "{report:?}");
    let raw = s.raw_mails();
    let wire = String::from_utf8(raw[0].clone()).unwrap();
    let (head, body) = wire.split_once("\r\n\r\n").unwrap();
    assert!(head.contains("Subject: Encrypted message\r\n"));
    assert!(head.contains("smime-type=authEnveloped-data"));
    let sealed = data_encoding::BASE64_MIME.decode(body.as_bytes()).unwrap();
    let opened = key.open(&sealed).expect("mail to this key");
    // The headers a provider sees are named inside as well (RFC 9788).
    let text = String::from_utf8(opened.clone()).unwrap();
    assert!(text.contains("HP-Outer: Subject: Encrypted message\r\n"));
    assert!(text.contains("hp=\"cipher\""));
    let inner = rtk_bridges::email::ReceivedMail::parse(&opened).unwrap();
    assert!(
        inner.text.contains("sealed for the human"),
        "{}",
        inner.text
    );
}

/// Mail a member signs with a key their live mail-signing binding names is that member's own words
/// (PRD §17.6 "Email", §4.11), whichever of the two standards signs it. The same mail from a key
/// nobody bound, with changed words, or once the binding is revoked is a stranger's.
#[cfg(all(feature = "openpgp", feature = "smime"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_mail_is_the_words_of_the_member_whose_live_binding_names_its_key() {
    Box::pin(signed_mail()).await;
}

/// `entity` in a `multipart/signed` mail that claims to be from another address than any other mail.
#[cfg(all(feature = "openpgp", feature = "smime"))]
fn signed(id: &str, protocol: &str, headers: &str, entity: &str, signature: &str) -> String {
    format!(
        "From: {id}@example.test\r\nTo: bridge@example.test\r\nSubject: rtk burn unsigned-words\r\nMessage-ID: <{id}@mail.example.test>\r\n{headers}MIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"{protocol}\"; micalg=sha-256; boundary=\"sig\"\r\n\r\n--sig\r\n{entity}\r\n--sig\r\n{signature}\r\n--sig--\r\n"
    )
}

#[cfg(all(feature = "openpgp", feature = "smime"))]
fn seconds() -> i64 {
    i64::try_from(rtk_env::Clock::now(&rtk_env::SystemClock).as_millis() / 1000).unwrap()
}

#[cfg(all(feature = "openpgp", feature = "smime"))]
async fn signed_mail() {
    use pgp::{
        composed::{ArmorOptions, DetachedSignature},
        crypto::hash::HashAlgorithm,
        types::{KeyDetails, Password},
    };
    use rtk_testkit::smime::MailKey;
    let _serial = SERIAL.lock().await;
    let s = Scenario::on(Arc::new(rtk_env::SystemClock), Platform::Email).await;
    let registration = s.adopted().await;
    let mut rng = SeededRng::from_u64(29);
    let openpgp = mail::recipient(&mut rng);
    let public = openpgp.to_public_key();
    let primary = public.primary_key.fingerprint().as_bytes().to_vec();
    let smime = MailKey::new("bob@example.test");
    let ids: Vec<Vec<u8>> = [
        rtk_proto::KeyMaterial::OpenPgp {
            fingerprint: primary.clone(),
            primary,
        },
        rtk_proto::KeyMaterial::X509 { spki: smime.spki() },
    ]
    .iter()
    .map(|key| key.id().unwrap().0.to_vec())
    .collect();
    // Bob's authority publishes both bindings in his KT entry, and the bridge reads them there.
    let certificate = s
        .bob
        .endpoint
        .identity()
        .await
        .unwrap()
        .certificate
        .statement;
    let mut facts = s.bob.facts.clone();
    let next = facts.kt.last().unwrap().lookup.head.size + 1;
    let mut bindings: Vec<_> = ids
        .into_iter()
        .map(|id| rtk_kt::ExternalKeyRoleBinding {
            key_fingerprint: id,
            role: rtk_proto::BindingRole::MailSigning.kt_name().into(),
            kt_position: next,
            valid_from: s.world.pki.now(),
            expires_at: Some(
                s.world
                    .pki
                    .now()
                    .saturating_add(rtk_types::DurationMs::from_days(1)),
            ),
            revoked_at: None,
            compromised_since: None,
        })
        .collect();
    let publish = |facts: &mut rtk_sdk::PrincipalFacts,
                   bindings: &[rtk_kt::ExternalKeyRoleBinding]| {
        facts.kt.push(
            s.world.pki.kt_with_attributes(
                certificate.clone(),
                bindings
                    .iter()
                    .cloned()
                    .map(rtk_kt::KtAttribute::ExternalKeyRole)
                    .collect(),
            ),
        );
    };
    publish(&mut facts, &bindings);
    s.member
        .endpoint
        .record_principal(facts.clone())
        .await
        .unwrap();

    let entity = |text: &str, subject: &str| {
        format!("Content-Type: text/plain; charset=utf-8\r\nSubject: {subject}\r\n\r\n{text}")
    };
    let pgp_part = |entity: &str| {
        let signature = DetachedSignature::sign_binary_data(
            &mut SeededRng::from_u64(31),
            &openpgp.primary_key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            entity.as_bytes(),
        )
        .unwrap()
        .to_armored_string(ArmorOptions::default())
        .unwrap();
        format!("Content-Type: application/pgp-signature\r\n\r\n{signature}")
    };
    let smime_part = |key: &MailKey, entity: &str| {
        format!(
            "Content-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
            data_encoding::BASE64.encode(&key.sign_streaming(entity.as_bytes()))
        )
    };
    let autocrypt = format!(
        "Autocrypt: addr=bob@example.test; keydata={}\r\n",
        data_encoding::BASE64.encode(&{
            use pgp::ser::Serialize;
            public.to_bytes().unwrap()
        })
    );
    const PGP: &str = "application/pgp-signature";
    const PKCS7: &str = "application/pkcs7-signature";
    let first = entity("written with OpenPGP", "hello");
    // The certificate is known by now, so the second mail need not carry it.
    let second = format!(
        "To: bridge@example.test\r\n{}",
        entity("OpenPGP again", "rtk archive the-thread")
    );
    let third = entity("written with S/MIME", "hello");
    let forged = entity("words Bob never signed", "hello");
    let stranger = MailKey::new("bob@example.test");
    let mut mails = vec![
        signed("one", PGP, &autocrypt, &first, &pgp_part(&first)),
        signed("two", PGP, "", &second, &pgp_part(&second)),
        signed("three", PKCS7, "", &third, &smime_part(&smime, &third)),
        signed("four", PGP, "", &forged, &pgp_part(&first)),
        signed("five", PKCS7, "", &third, &smime_part(&stranger, &third)),
    ];
    // A signature proves who wrote a mail, and whoever ever received one can send it on: what Bob
    // signed long ago, at no stated time or for somebody else is not something he says here now.
    let old = entity("signed last month", "rtk archive everything");
    // A command nobody is named for is nobody's: the mail says who wrote it, and not for whom.
    let recent = entity("signed last week", "rtk archive for-whom");
    let undated = entity("signed at no time", "hello");
    let ago = |days: i64| Some(seconds() - days * 86_400);
    let dated = |text: &str, at: Option<i64>| {
        format!(
            "Content-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
            data_encoding::BASE64.encode(&smime.sign_streaming_at(text.as_bytes(), at))
        )
    };
    let old_pgp = entity("signed last month with OpenPGP", "rtk archive everything");
    let old_pgp_part = {
        use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
        let mut config = SignatureConfig::from_key(
            &mut SeededRng::from_u64(37),
            &openpgp.primary_key,
            SignatureType::Binary,
        )
        .unwrap();
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(
                pgp::types::Timestamp::from_secs(u32::try_from(ago(30).unwrap()).unwrap()),
            ))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(
                openpgp.primary_key.fingerprint(),
            ))
            .unwrap(),
        ];
        let signature = config
            .sign(&openpgp.primary_key, &Password::empty(), old_pgp.as_bytes())
            .unwrap();
        format!(
            "Content-Type: application/pgp-signature\r\n\r\n{}",
            DetachedSignature::new(signature)
                .to_armored_string(ArmorOptions::default())
                .unwrap()
        )
    };
    let to = |recipients: &str, text: &str| {
        format!("To: {recipients}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{text}")
    };
    let for_carol = to("Carol <carol@example.test>", "for Carol alone");
    let for_both = to(
        "carol@example.test, The Bridge <Bridge@example.test>",
        "for Carol and the space",
    );
    mails.extend([
        signed("old", PKCS7, "", &old, &dated(&old, ago(8))),
        signed("recent", PKCS7, "", &recent, &dated(&recent, ago(6))),
        signed("undated", PKCS7, "", &undated, &dated(&undated, None)),
        signed("old-pgp", PGP, "", &old_pgp, &old_pgp_part),
        signed("carol", PGP, "", &for_carol, &pgp_part(&for_carol)),
        signed("both", PKCS7, "", &for_both, &smime_part(&smime, &for_both)),
    ]);
    let count = mails.len();
    let mailbox = Arc::new(Mailbox {
        mails: Mutex::new((1..).zip(mails.drain(..)).collect()),
        reads: Mutex::default(),
        renumbered: Default::default(),
        behind: Default::default(),
    });
    let source = CustodianInbound {
        transport: Arc::new(CustodianPlatform::with_gate(
            Shared(mailbox.clone()),
            rtk_net::Origin::parse("imaps://mail.example.test").unwrap(),
            Profile {
                platform: "email".into(),
                account: "bridge@example.test".into(),
                gateway: "".into(),
                gateway_pin: [0; 32],
            },
            Authorizer(SigningKey::generate(
                &mut SeededRng::from_u64(8),
                KeyClass::Session,
            )),
        )),
        credential: SecretHandleId::from_bytes([8; 16]),
        store: s.store.clone(),
        clock: Arc::new(rtk_env::SystemClock),
    };
    let mut accepted = 0;
    while accepted < count {
        let report = s
            .bridge
            .inbound_pass(&registration, &source, &NoFiles, &*s.m)
            .await
            .unwrap();
        assert_eq!(report.deferred, None, "{report:?}");
        assert_eq!(report.dropped, [], "{report:?}");
        assert_ne!(report.accepted, 0);
        accepted += report.accepted;
    }
    let bob = serde_json::json!({"MemberVerified": {"principal": s.bob.principal}});
    let messages = s.bridged_messages_count(count).await;
    let trust = |text: &str| -> Vec<serde_json::Value> {
        messages
            .iter()
            .filter(|message| message["text"].as_str().unwrap().trim_end() == text)
            .map(|message| message["trust"].clone())
            .collect()
    };
    assert_eq!(trust("written with OpenPGP"), std::slice::from_ref(&bob));
    assert_eq!(trust("OpenPGP again"), std::slice::from_ref(&bob));
    assert_eq!(
        trust("written with S/MIME"),
        [bob.clone(), "BridgeAsserted".into()]
    );
    assert_eq!(trust("words Bob never signed"), ["BridgeAsserted"]);
    let refused = |text: &str| {
        let message = messages
            .iter()
            .find(|message| message["text"].as_str().unwrap().trim_end() == text)
            .unwrap();
        assert_eq!(message["trust"], "BridgeAsserted", "{text}");
        message["refused_signature"].clone()
    };
    assert_eq!(refused("signed last month"), "outside-window");
    assert_eq!(refused("signed last month with OpenPGP"), "outside-window");
    assert_eq!(refused("signed at no time"), "undated");
    assert_eq!(refused("for Carol alone"), "other-recipients");
    for text in ["signed last week", "for Carol and the space"] {
        assert_eq!(trust(text), std::slice::from_ref(&bob), "{text}");
    }
    // A reader is told so, by an endpoint that knows the bridge and asked whether it still is one.
    s.a.confirm_bridge_messages(s.space).await.unwrap();
    let told = |text: &'static str| {
        let s = &s;
        async move {
            for row in s.alice.endpoint.history(s.space).await.unwrap() {
                if row.kind != rtk_types::Kind::External {
                    continue;
                }
                let view = s.alice.endpoint.bridge_message(row.message).await.unwrap();
                let rtk_proto::Payload::External(payload) = view.payload else {
                    continue;
                };
                let read = s
                    .alice
                    .endpoint
                    .external(row.message, view.facts.author, view.facts.at, payload)
                    .await
                    .unwrap();
                if String::from_utf8(read.body.clone()).unwrap().trim_end() == text {
                    return read.statement();
                }
            }
            panic!("{text} is not in the space")
        }
    };
    assert!(
        told("OpenPGP again")
            .await
            .starts_with(&format!("member-verified: signed by {}", s.bob.principal))
    );
    assert!(!told("OpenPGP again").await.contains("for whom"));
    let unaddressed = told("signed last week").await;
    assert!(
        unaddressed.starts_with(&format!("member-verified: signed by {}", s.bob.principal))
            && unaddressed.ends_with(
                "the signature does not say for whom, so anyone who received this mail could have sent it here"
            ),
        "{unaddressed}"
    );
    assert!(
        told("signed at no time")
            .await
            .ends_with("was not accepted, because it does not say when it was made")
    );
    // Bob's signed Subject is his command; the one outside his signature, which anyone could have
    // written on the same mail, is never read as his.
    let operations: Vec<_> = messages
        .iter()
        .filter(|message| message["trust"] == bob)
        .filter_map(|message| message["operation"]["name"].as_str())
        .collect();
    assert_eq!(operations, ["archive", "archive"]);
    // It becomes a proposal the bridge asks Bob to confirm, never an executed operation.
    let asked = world::until(&s.bob.endpoint, || async {
        let requests = rtk_bridges::principal::operation_proposals(
            &s.bob.endpoint,
            &s.attacher_store,
            s.space,
            s.member.principal,
        )
        .await
        .unwrap();
        (requests.len() >= 4).then_some(requests)
    })
    .await;
    let shown: Vec<_> = asked
        .iter()
        .map(|(proposal, _)| rtk_bridges::identity::render(proposal).unwrap())
        .collect();
    let own = shown.iter().filter(|text| text.contains("your signature"));
    assert_eq!(
        own.count(),
        1,
        "only the command whose signature names the bridge: {shown:#?}"
    );
    // A command nobody signed is asked of him too, as an approver, and is told apart: anybody can
    // write that address. No more than three of them wait at once, whatever addresses they claim.
    let claimed: Vec<_> = shown
        .iter()
        .filter(|text| {
            text.contains("claims to be from \"") && text.contains("@example.test\". Nothing")
        })
        .collect();
    assert_eq!(claimed.len(), 3, "{shown:#?}");

    // Bob revokes the bindings: the next mail under the same key is a stranger's.
    let next = facts.kt.last().unwrap().lookup.head.size + 1;
    for binding in &mut bindings {
        binding.revoked_at = Some(next);
    }
    publish(&mut facts, &bindings);
    s.member.endpoint.record_principal(facts).await.unwrap();
    let last = entity("after the revocation", "hello");
    mailbox.mails.lock().unwrap().push((
        u32::try_from(count).unwrap() + 1,
        signed("six", PKCS7, "", &last, &smime_part(&smime, &last)),
    ));
    let report = s
        .bridge
        .inbound_pass(&registration, &source, &NoFiles, &*s.m)
        .await
        .unwrap();
    assert_eq!(report.accepted, 1, "{report:?}");
    let messages = s.bridged_messages_count(count + 1).await;
    assert_eq!(
        messages[count]["text"].as_str().unwrap(),
        "after the revocation"
    );
    assert_eq!(messages[count]["trust"], "BridgeAsserted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_mail_reply_waits_for_reconciliation_without_sending_again() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::on(Arc::new(rtk_env::SystemClock), Platform::Email).await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "posted once").await;
    s.fake.lose_next_reply();
    let first = s.bridge.mirror_pass(&registration).await.unwrap();
    assert!(
        matches!(first.deferred, Some(Outcome::OutcomeUnknown { .. })),
        "{first:?}"
    );
    assert_eq!(s.mails().len(), 1);
    assert!(s.mails()[0].2.contains("posted once"));
    let carrier = s.bridge_carrier();
    let endpoint = &s.member.endpoint;
    let unknown = endpoint.unknown_effects(Some(carrier)).await.unwrap();
    assert_eq!(unknown.effects.len(), 1);
    let request = unknown.effects[0].request;
    s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(s.mails().len(), 1);
    let runner = rtk_sdk::EffectRunner::new(endpoint.clone());
    runner
        .reconcile(
            &s.m,
            carrier,
            request,
            rtk_proto::Resolution::ConfirmedDone,
            "mail server confirmed receipt".into(),
        )
        .await
        .unwrap();
    let settled = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(settled.posted, 1, "{settled:?}");
    assert!(
        endpoint
            .unknown_effects(Some(carrier))
            .await
            .unwrap()
            .effects
            .is_empty()
    );
    assert_eq!(runner.duplicates(carrier, request).await.unwrap(), 0);
    assert_eq!(s.mails().len(), 1);
}
