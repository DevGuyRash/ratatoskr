#![cfg(all(unix, feature = "email", feature = "slack", feature = "github"))]
//! The email bridge as a member endpoint against a real broker (PRD §17.6 email, mirror mode):
//! an opted-in author's message is mailed once to the conversation partner, a stranger's mail is
//! read through the custodian's mailbox use and sealed into the space as bridge-asserted data
//! once, and the bridge's own mail never comes back.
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
}
impl Gate for Mailbox {
    async fn call(&self, call: GateCall) -> rtk_bridges::Result<GateAnswer> {
        let GateCall::Use(call) = call else {
            panic!("a mailbox read is a bound use");
        };
        let Request::Mailbox {
            mailbox, after_uid, ..
        } = Request::decode(call.content.as_ref().unwrap()).unwrap()
        else {
            panic!("a mailbox read");
        };
        assert_eq!(mailbox, "INBOX");
        self.reads.lock().unwrap().push(after_uid);
        let next = self
            .mails
            .lock()
            .unwrap()
            .iter()
            .find(|(uid, _)| *uid > after_uid)
            .cloned();
        let body = match next {
            Some((uid, mime)) => serde_json::json!({
                "uid": uid,
                "uid_validity": 42,
                "mail": data_encoding::BASE64.encode(mime.as_bytes()),
            }),
            None => serde_json::json!({}),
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
            },
            content: Some(request.encode().unwrap().into()),
            register: None,
        })
    }
}

impl world::Scenario {
    /// Every mail the fake server accepted: sender, recipient and the text the client shows.
    /// The MIME of every mail the bridge sent, as the mail provider received it.
    #[cfg(feature = "openpgp")]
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
    });
    struct Shared(Arc<Mailbox>);
    impl Gate for Shared {
        async fn call(&self, call: GateCall) -> rtk_bridges::Result<GateAnswer> {
            self.0.call(call).await
        }
    }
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
    let source = CustodianInbound {
        transport,
        credential: SecretHandleId::from_bytes([8; 16]),
        store: s.store.clone(),
        clock: Arc::new(rtk_env::SystemClock),
    };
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
    let secret = mail::recipient(&mut rng);
    let public = secret.to_public_key();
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
            relay: Some((
                public.to_armored_string(Default::default()).unwrap(),
                bound.clone(),
            )),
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
    let start = wire.find("-----BEGIN PGP MESSAGE-----").unwrap();
    let end = wire.find("-----END PGP MESSAGE-----").unwrap() + "-----END PGP MESSAGE-----".len();
    let (message, _) =
        Message::from_armor(std::io::BufReader::new(&wire.as_bytes()[start..end])).unwrap();
    let mut decrypted = message.decrypt(&Password::empty(), &secret).unwrap();
    let clear = String::from_utf8(decrypted.as_data_vec().unwrap()).unwrap();
    let inner = rtk_bridges::email::ReceivedMail::parse(clear.as_bytes()).unwrap();
    assert!(
        inner.text.contains("sealed for the human"),
        "{}",
        inner.text
    );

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
    assert_eq!(s.raw_mails().len(), 1, "nothing more is mailed");
}
