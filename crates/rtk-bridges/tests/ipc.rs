#![cfg(all(
    any(unix, windows),
    feature = "slack",
    any(
        feature = "openpgp",
        feature = "sms",
        all(feature = "telegram", any(feature = "matrix", feature = "github"))
    )
))]
#[cfg(feature = "openpgp")]
use rtk_bridges::Platform;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_custodian::protocol::{GateAnswer, GateCall, GateFacts, UseAnswer, UseCall};
use rtk_proto::{Signed, UseRequest, UseResult};
use rtk_types::*;
use std::sync::Arc;

struct Gate {
    key: SigningKey,
}
impl rtk_bridges::transport::BoundUseAuthorizer for Gate {
    async fn authorize_bound(
        &self,
        handle: SecretHandleId,
        profile: &rtk_custodian::adapter::platform::Profile,
        request: &rtk_custodian::adapter::platform::Request,
        permit: Option<&rtk_sdk::EffectPermit>,
    ) -> rtk_bridges::Result<UseCall> {
        let effect = permit.map_or(
            rtk_proto::UseEffect::Internal,
            rtk_sdk::EffectPermit::custodian_effect,
        );
        let use_name = format!("bound:bridge-platform:{}", request.operation());
        Ok(UseCall {
            passport: Signed::sign(
                UseRequest {
                    handle,
                    use_name: use_name.clone(),
                    parameters: rtk_codec::to_vec(&profile.parameters(request).unwrap()).unwrap(),
                    space: permit.map_or(SpaceId::from_bytes([1; 16]), |p| p.space),
                    request_id: permit.map_or(RequestId::from_bytes([2; 16]), |p| p.request),
                    effect,
                    clause: use_name,
                    nonce: [6; 32],
                    cell_key: self.key.verifying_key(),
                    attestation: vec![],
                    on_behalf_of: None,
                },
                &self.key,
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
#[cfg(all(feature = "matrix", feature = "telegram"))]
#[tokio::test]
async fn authenticated_polling_maps_platform_users_files_commands_and_matrix_gate() {
    use rtk_bridges::transport::{CustodianPlatform, Session};
    use rtk_custodian::adapter::platform::Profile;
    for platform in ["matrix", "matrix-encrypted", "telegram", "slack"] {
        let dir = rtk_testkit::private_tempdir().unwrap();
        let socket = dir.path().join("custodian.sock");
        let mut rng = SeededRng::from_u64(301);
        let registry = rtk_ipc::TokenRegistry::new();
        let token = Arc::new(registry.mint(&mut rng).unwrap());
        let signer = SigningKey::generate(&mut rng, KeyClass::Session);
        let public = signer.verifying_key();
        let listener = rtk_ipc::IpcListener::bind(
            &socket,
            rtk_ipc::PeerAuthorization::for_current_user(registry),
        )
        .await
        .unwrap();
        let transport = CustodianPlatform::new(
            socket,
            token,
            rtk_net::Origin::parse("https://platform.example.test").unwrap(),
            Profile {
                platform: if platform == "matrix-encrypted" {
                    "matrix"
                } else {
                    platform
                }
                .into(),
                account: "bridge".into(),
                gateway: "wss://platform.example.test".into(),
                gateway_pin: [0; 32],
            },
            Gate { key: signer },
        );
        // Connection authentication is fresh even when the queued event is older than five minutes.
        let now = Timestamp::from_millis(2_000_000);
        let server = async {
            for event_index in 0..if platform == "slack" {
                3
            } else if platform.starts_with("matrix") {
                2
            } else {
                1
            } {
                let mut stream = listener
                    .accept()
                    .await
                    .unwrap()
                    .authenticate()
                    .await
                    .unwrap();
                let bytes = stream.recv().await.unwrap();
                let GateCall::Use(call) = rtk_codec::from_slice(&bytes).unwrap() else {
                    panic!("use");
                };
                call.passport.verify(&public).unwrap();
                assert_eq!(
                    call.passport.statement.effect,
                    rtk_proto::UseEffect::Internal
                );
                if platform == "slack" {
                    let request: rtk_custodian::adapter::platform::Request =
                        rtk_codec::from_slice(call.content.as_ref().unwrap()).unwrap();
                    let rtk_custodian::adapter::platform::Request::Socket { acknowledge, .. } =
                        request
                    else {
                        panic!("socket");
                    };
                    assert_eq!(
                        acknowledge.as_deref(),
                        if event_index <= 1 {
                            None
                        } else {
                            Some("echo-envelope")
                        }
                    );
                }
                let body = match platform {
                    "matrix" | "matrix-encrypted" if event_index == 0 => {
                        let next = if platform == "matrix" {
                            "cursor-1"
                        } else {
                            "cursor-2"
                        };
                        serde_json::json!({"next_batch":next,"active":["room"],"invited":[]})
                    }
                    "matrix-encrypted" => {
                        serde_json::json!({"chunk":[{"type":"m.room.encrypted"}]})
                    }
                    "matrix" => {
                        serde_json::json!({"chunk":[{"type":"m.room.encrypted"},{"type":"m.room.message","content":{"url":"https://evil.test/file"}},{"event_id":"event-1","type":"m.room.message","sender":"human","origin_server_ts":1000000,"content":{"msgtype":"m.file","body":"note.txt","url":"mxc://matrix.example/asset","info":{"mimetype":"text/plain"}}}]})
                    }
                    "telegram" => {
                        serde_json::json!({"ok":true,"result":[{"update_id":4,"message":{"chat":{"id":-7},"migrate_to_chat_id":-77}},{"update_id":5,"message":{"message_id":1,"date":1000,"from":{"id":8,"is_bot":false},"chat":{"id":-77},"text":"renumbered"}},{"update_id":6,"message":{"from":{"id":8},"document":{}}},{"update_id":7,"message":{"message_id":3,"date":1000,"from":{"id":8,"is_bot":false},"chat":{"id":-99},"document":{"file_id":"file-1","file_name":"note.txt","mime_type":"text/plain"}}}]})
                    }
                    _ if event_index == 0 => {
                        serde_json::json!({"event":null,"acknowledge":null,"cursor":null})
                    }
                    _ if event_index == 1 => {
                        serde_json::json!({"event":{"event":{"bot_id":"our-bot"}},"acknowledge":"echo-envelope","cursor":null})
                    }
                    _ => {
                        serde_json::json!({"event":{"team_id":"team","user_id":"human","channel_id":"channel","command":"/burn","text":"message-17"},"acknowledge":"envelope-17","cursor":null})
                    }
                };
                let output=serde_json::to_vec(&serde_json::json!({"status":200,"body":data_encoding::BASE64.encode(&serde_json::to_vec(&body).unwrap())})).unwrap();
                let answer = GateAnswer::Use(UseAnswer {
                    result: UseResult::Done {
                        output,
                        echo_detected: false,
                        ledger_ordinal: 1,
                    },
                    ledger: None,
                    reserve: None,
                    retry_ready: false,
                    before_call: false,
                });
                stream
                    .send(&rtk_codec::to_vec(&answer).unwrap())
                    .await
                    .unwrap();
            }
        };
        let client = async {
            let handle = SecretHandleId::from_bytes([3; 16]);
            if platform == "matrix-encrypted" {
                let batch = transport
                    .poll(
                        handle,
                        "platform/test",
                        "workspace",
                        &Default::default(),
                        Some("7".into()),
                        &mut Default::default(),
                        now,
                    )
                    .await
                    .unwrap();
                assert!(batch.events.is_empty());
                assert_eq!(batch.next_cursor.as_deref(), Some("cursor-2"));
                assert_eq!(batch.skipped, vec![Outcome::CapabilityAbsent]);
                return;
            }
            let event = if platform == "slack" {
                assert!(matches!(
                    transport
                        .receive(handle, "slack/team", None, None, now)
                        .await
                        .unwrap(),
                    Session::Quiet
                ));
                let Session::Event(skipped) = transport
                    .receive(handle, "slack/team", None, None, now)
                    .await
                    .unwrap()
                else {
                    panic!("the bot's own event");
                };
                assert_eq!(
                    skipped.event.err().unwrap().outcome(),
                    Outcome::PolicyDenied
                );
                let Session::Event(command) = transport
                    .receive(
                        handle,
                        "slack/team",
                        skipped.acknowledge,
                        skipped.cursor,
                        now,
                    )
                    .await
                    .unwrap()
                else {
                    panic!("a slash command");
                };
                command.event.unwrap()
            } else {
                let batch = transport
                    .poll(
                        handle,
                        "platform/test",
                        "workspace",
                        // Attached again under the number the group has now.
                        &["-77".to_owned()].into(),
                        // After a quiet week Telegram may count on from below.
                        Some("700".into()),
                        &mut Default::default(),
                        now,
                    )
                    .await
                    .unwrap();
                assert_eq!(batch.events.len(), if platform == "matrix" { 1 } else { 2 });
                if platform == "telegram" {
                    assert_eq!(batch.events[0].message().unwrap().channel, "-77");
                }
                assert_eq!(
                    batch.skipped.len(),
                    if platform == "matrix" { 2 } else { 1 }
                );
                assert_eq!(
                    batch.next_cursor.as_deref(),
                    Some(if platform == "matrix" {
                        "cursor-1"
                    } else {
                        "8"
                    })
                );
                batch.events.into_iter().next_back().unwrap()
            };
            let message = event.message().unwrap();
            assert_eq!(message.trust, rtk_bridges::ingest::Trust::BridgeAsserted);
            if platform == "slack" {
                assert_eq!(event.event_id(), "envelope-17");
                assert_eq!(message.operation.unwrap().name, "burn");
            } else {
                assert_eq!(event.files().unwrap().len(), 1);
            }
        };
        tokio::join!(server, client);
    }
}

#[cfg(feature = "openpgp")]
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;

/// The evidence an email bridge ships on: the whole first wave's notify stream first, then the
/// email ingest/mirror record (PRD §25 E3).
#[cfg(feature = "openpgp")]
fn mail_milestones(at: Timestamp, record: &str) -> rtk_bridges::platform::Milestones {
    let mut milestones = rtk_bridges::platform::Milestones::default();
    let mut ship = |platform, stage| {
        milestones
            .record(rtk_bridges::platform::Milestone {
                platform,
                stage,
                test_record: record.into(),
                at,
            })
            .unwrap()
    };
    for platform in Platform::FIRST_WAVE {
        ship(platform, rtk_bridges::platform::Stage::NotifyEgress);
    }
    ship(Platform::Email, rtk_bridges::platform::Stage::IngestMirror);
    milestones
}
#[cfg(feature = "openpgp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_mail_replayed_under_a_new_uid_has_one_sdk_receipt() {
    use pgp::{
        composed::{KeyType, SecretKeyParamsBuilder},
        types::{KeyDetails, Password},
    };
    use rtk_bridges::{
        email::BoundEmailSigner,
        ingest::Ingest,
        store::BridgeStore,
        transport::{CustodianPlatform, MailboxRead},
    };
    let pki = sdk::system_pki();
    let member = sdk::Member::enroll(&pki, 9301, rtk_proto::PrincipalKind::Human).await;
    let broker = pki.sqlite_broker();
    let client = rtk_sdk::BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(sdk::WAIT).await.unwrap();
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let dir = rtk_testkit::private_tempdir().unwrap();
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("bridge.db")).unwrap(),
        pki.pool.clone(),
    );
    let mut rng = SeededRng::from_u64(9302);
    let signer = Arc::new(SigningKey::generate(&mut rng, KeyClass::Device));
    let registration = RegistrationId::from_bytes([93; 16]);
    use rtk_bridges::registration::{Config, Mode, Registration, RegistrationChecks};
    let config = Config {
        id: registration,
        generation: Generation(1),
        space,
        registrant: member.principal,
        device: member.device,
        platform: Platform::Email,
        mode: Mode::Mirror,
        credential: Some(SecretHandleId::from_bytes([9; 16])),
        destination_name: "Bridge mailbox".into(),
        namespace: "bridge@example.test".into(),
        target: "human@example.test".into(),
        placement: rtk_labels::inventory::Placement::EndpointLocal,
        expires: pki.now().saturating_add(DurationMs::from_hours(1)),
    };
    let milestones = mail_milestones(pki.now(), "mail pipeline");
    let checks = RegistrationChecks {
        caller: member.principal,
        authority: Ok(()),
        space_policy: Ok(()),
        approval: Ok(()),
        approved_text: Some(config.approval_text()),
        locked: false,
        private_repository: true,
    };
    let mail_registration = Registration::create(
        config,
        checks,
        &milestones,
        store.clone(),
        &MailJournal(rtk_bridges::registration::EndpointPublisher {
            endpoint: &member.endpoint,
            client: &client,
        }),
        pki.now(),
    )
    .await
    .unwrap();

    member
        .endpoint
        .register_ingest_route(rtk_sdk::IngestRoute {
            registration,
            space,
            thread: member.endpoint.space_info(space).await.unwrap().main_thread,
            verifier: signer.verifying_key(),
            source: "email/bridge@example.test".into(),
            host_operated: false,
        })
        .await
        .unwrap();
    let ingest = Ingest {
        identities: rtk_bridges::identity::Identities::new(store.clone()),
        store,
        registration,
        signer,
    };
    let secret = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Signer <human@example.test>".into())
        .build()
        .unwrap()
        .generate(&mut rng)
        .unwrap();
    let public = secret.to_public_key();
    let entity = b"Content-Type: text/plain\r\n\r\nsigned message";
    let signature = pgp::composed::DetachedSignature::sign_binary_data(
        &mut rng,
        &secret.primary_key,
        &Password::empty(),
        pgp::crypto::hash::HashAlgorithm::Sha256,
        &entity[..],
    )
    .unwrap()
    .to_armored_string(Default::default())
    .unwrap();
    let socket = dir.path().join("custodian.sock");
    let registry = rtk_ipc::TokenRegistry::new();
    let token = Arc::new(registry.mint(&mut rng).unwrap());
    let listener = rtk_ipc::IpcListener::bind(
        &socket,
        rtk_ipc::PeerAuthorization::for_current_user(registry),
    )
    .await
    .unwrap();
    let transport = CustodianPlatform::new(
        socket,
        token,
        rtk_net::Origin::parse("imaps://mail.example.test").unwrap(),
        rtk_custodian::adapter::platform::Profile {
            platform: "email".into(),
            account: "bridge@example.test".into(),
            gateway: "".into(),
            gateway_pin: [0; 32],
        },
        Gate {
            key: SigningKey::generate(&mut rng, KeyClass::Session),
        },
    );
    let server = async {
        for uid in 1..=5 {
            let mut stream = listener
                .accept()
                .await
                .unwrap()
                .authenticate()
                .await
                .unwrap();
            let call: GateCall = rtk_codec::from_slice(&stream.recv().await.unwrap()).unwrap();
            assert!(matches!(call, GateCall::Use(_)));
            let message_id = if uid == 5 {
                "Message-ID: <bridge-echo@ratatoskr.invalid>\r\n"
            } else {
                ""
            };
            let mime = format!(
                "From: envelope{uid}@example.test\r\n{message_id}Subject: outer {uid}\r\nContent-Type: multipart/signed; boundary=\"signed\"; protocol=\"application/pgp-signature\"\r\n\r\n--signed\r\n{}\r\n--signed\r\nContent-Type: application/pgp-signature\r\n\r\n{signature}\r\n--signed--\r\n",
                std::str::from_utf8(entity).unwrap()
            );
            let body = serde_json::to_vec(&serde_json::json!({"uid":uid,"uid_validity":42,"mail":data_encoding::BASE64.encode(mime.as_bytes())})).unwrap();
            let output = serde_json::to_vec(
                &serde_json::json!({"status":200,"body":data_encoding::BASE64.encode(&body)}),
            )
            .unwrap();
            stream
                .send(
                    &rtk_codec::to_vec(&GateAnswer::Use(UseAnswer {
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
                    .unwrap(),
                )
                .await
                .unwrap();
        }
    };
    let receive = async {
        let blobs = sdk::blobs::Blobs::start(&pki).await;
        let mut receipt = None;
        for uid in 1..=5 {
            let MailboxRead::Mail(event) = transport
                .receive_mail(
                    SecretHandleId::from_bytes([9; 16]),
                    "INBOX".into(),
                    uid - 1,
                    Some(42),
                    false,
                )
                .await
                .unwrap()
            else {
                panic!("a mail");
            };
            assert_eq!(event.uid, uid);
            if uid >= 3 {
                if uid == 5 {
                    mail_registration
                        .apply_authority(&rtk_proto::AuthorityEvent::RegistrationRemoved {
                            space,
                            registration,
                            kind: rtk_proto::RegistrationKind::Bridge,
                        })
                        .await
                        .unwrap();
                }
                let now = if uid == 4 {
                    mail_registration.config().expires
                } else {
                    pki.now()
                };
                let result = ingest
                    .accept_mail(&member.endpoint, event, space, now, &blobs)
                    .await;
                if uid == 3 {
                    let id = result.unwrap();
                    assert_ne!(Some(id), receipt);
                    client.wait_accepted(id, sdk::WAIT).await.unwrap();
                } else {
                    assert_eq!(result.unwrap_err().outcome(), Outcome::PolicyDenied);
                }
                continue;
            }
            let bound = BoundEmailSigner::parse(
                &public.to_armored_string(Default::default()).unwrap(),
                public.primary_key.fingerprint().as_bytes().to_vec(),
                member.principal,
                pki.now().saturating_add(DurationMs::from_hours(1)),
            )
            .unwrap();
            let id = ingest
                .accept_signed_mail(
                    &member.endpoint,
                    event,
                    space,
                    pki.now(),
                    &blobs,
                    bound,
                    &pki.pool,
                )
                .await
                .unwrap();
            client.wait_accepted(id, sdk::WAIT).await.unwrap();
            if let Some(first) = receipt {
                assert_eq!(
                    id, first,
                    "the signed body, not the UID, identifies the message"
                );
            }
            receipt = Some(id);
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        tokio::join!(server, receive);
    })
    .await
    .unwrap();
    client.close().await;
}

#[cfg(feature = "openpgp")]
struct MailJournal<'a>(rtk_bridges::registration::EndpointPublisher<'a>);

#[cfg(feature = "openpgp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_blob_failure_seals_the_text_and_an_attachment_refusal() {
    use rtk_bridges::{registration::*, store::BridgeStore, transport::MailboxRead};
    let pki = sdk::system_pki();
    let member = sdk::Member::enroll(&pki, 9401, rtk_proto::PrincipalKind::Human).await;
    let broker = pki.sqlite_broker();
    let client = rtk_sdk::BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(sdk::WAIT).await.unwrap();
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let dir = rtk_testkit::private_tempdir().unwrap();
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("bridge.db")).unwrap(),
        pki.pool.clone(),
    );
    let mut rng = SeededRng::from_u64(9402);
    let signer = Arc::new(SigningKey::generate(&mut rng, KeyClass::Device));
    let config = Config {
        id: RegistrationId::from_bytes([94; 16]),
        generation: Generation(1),
        space,
        registrant: member.principal,
        device: member.device,
        platform: Platform::Email,
        mode: Mode::Mirror,
        credential: Some(SecretHandleId::from_bytes([9; 16])),
        destination_name: "Bridge mailbox".into(),
        namespace: "bridge@example.test".into(),
        target: "human@example.test".into(),
        placement: rtk_labels::inventory::Placement::EndpointLocal,
        expires: pki.now().saturating_add(DurationMs::from_hours(1)),
    };
    let evidence = mail_milestones(pki.now(), "mail native attachment fixture");
    let checks = RegistrationChecks {
        caller: member.principal,
        authority: Ok(()),
        space_policy: Ok(()),
        approval: Ok(()),
        approved_text: Some(config.approval_text()),
        locked: false,
        private_repository: true,
    };
    let mut wrong_config = config.clone();
    wrong_config.id = RegistrationId::from_bytes([95; 16]);
    wrong_config.namespace = "other@example.test".into();
    let registration = Registration::create(
        config,
        checks,
        &evidence,
        store.clone(),
        &MailJournal(EndpointPublisher {
            endpoint: &member.endpoint,
            client: &client,
        }),
        pki.now(),
    )
    .await
    .unwrap();
    let wrong_checks = RegistrationChecks {
        caller: member.principal,
        authority: Ok(()),
        space_policy: Ok(()),
        approval: Ok(()),
        approved_text: Some(wrong_config.approval_text()),
        locked: false,
        private_repository: true,
    };
    let wrong_registration = Registration::create(
        wrong_config,
        wrong_checks,
        &evidence,
        store.clone(),
        &MailJournal(EndpointPublisher {
            endpoint: &member.endpoint,
            client: &client,
        }),
        pki.now(),
    )
    .await
    .unwrap();
    member
        .endpoint
        .register_ingest_route(rtk_sdk::IngestRoute {
            registration: registration.config().id,
            space,
            thread: member.endpoint.space_info(space).await.unwrap().main_thread,
            verifier: signer.verifying_key(),
            source: "email/bridge@example.test".into(),
            host_operated: false,
        })
        .await
        .unwrap();
    let ingest = rtk_bridges::ingest::Ingest {
        store: store.clone(),
        identities: rtk_bridges::identity::Identities::new(store.clone()),
        registration: registration.config().id,
        signer: signer.clone(),
    };
    let wrong_ingest = rtk_bridges::ingest::Ingest {
        store: store.clone(),
        identities: rtk_bridges::identity::Identities::new(store.clone()),
        registration: wrong_registration.config().id,
        signer,
    };
    let mime = b"From: human@example.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=parts\r\n\r\n--parts\r\nContent-Type: text/plain\r\n\r\nmail text survives\r\n--parts\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=plan.txt\r\n\r\nfile bytes\r\n--parts--\r\n";
    let request = rtk_custodian::adapter::platform::Request::Mailbox {
        mailbox: "INBOX".into(),
        after_uid: 0,
        uid_validity: Some(42),
        idle: false,
    };
    let (_fixture, transport, server) = bound_fixture(
        "email",
        vec![
            (
                request.clone(),
                serde_json::json!({"uid":1,"uid_validity":42,"mail":data_encoding::BASE64.encode(mime)}),
            ),
            (
                request,
                serde_json::json!({"uid":2,"uid_validity":42,"mail":data_encoding::BASE64.encode(mime)}),
            ),
        ],
    )
    .await;
    let MailboxRead::Mail(event) = transport
        .receive_mail(
            SecretHandleId::from_bytes([9; 16]),
            "INBOX".into(),
            0,
            Some(42),
            false,
        )
        .await
        .unwrap()
    else {
        panic!("a mail");
    };
    let event_id = "42/1".to_owned();
    assert_eq!(
        wrong_ingest
            .accept_mail(
                &member.endpoint,
                event,
                space,
                pki.now(),
                &UnavailableMailBlobs
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetMismatch
    );
    assert!(
        member
            .endpoint
            .ingest_receipt(wrong_ingest.registration, event_id)
            .await
            .unwrap()
            .is_none()
    );
    let MailboxRead::Mail(event) = transport
        .receive_mail(
            SecretHandleId::from_bytes([9; 16]),
            "INBOX".into(),
            0,
            Some(42),
            false,
        )
        .await
        .unwrap()
    else {
        panic!("a mail");
    };
    let id = ingest
        .accept_mail(
            &member.endpoint,
            event,
            space,
            pki.now(),
            &UnavailableMailBlobs,
        )
        .await
        .unwrap();
    client.wait_accepted(id, sdk::WAIT).await.unwrap();
    let message = member.endpoint.sent_ref(id).await.unwrap();
    let body = member.endpoint.body(message).await.unwrap();
    assert!(body.attachments.is_empty());
    let rtk_proto::Payload::External(external) = body.payload else {
        panic!("mail is not external data")
    };
    let parsed: rtk_bridges::ingest::InboundMessage =
        serde_json::from_slice(&external.content).unwrap();
    assert_eq!(parsed.text.trim(), "mail text survives");
    assert_eq!(parsed.attachment_refusals.len(), 1);
    assert_eq!(
        parsed.attachment_refusals[0].reason,
        Outcome::TargetUnavailable
    );
    assert_eq!(
        parsed.account.user,
        rtk_bridges::email::UNAUTHENTICATED_SENDER
    );
    server.await.unwrap();
    client.close().await;
}

#[cfg(feature = "openpgp")]
struct UnavailableMailBlobs;
#[cfg(feature = "openpgp")]
impl rtk_sdk::BlobTransport for UnavailableMailBlobs {
    async fn put(&self, _: SpaceId, _: [u8; 32], _: u32, _: Vec<u8>) -> rtk_sdk::Result<()> {
        Err(Outcome::TargetUnavailable.into())
    }
    async fn seal(&self, _: SpaceId, _: [u8; 32], _: u32) -> rtk_sdk::Result<()> {
        Err(Outcome::TargetUnavailable.into())
    }
    async fn get(&self, _: SpaceId, _: [u8; 32], _: u32) -> rtk_sdk::Result<Vec<u8>> {
        Err(Outcome::TargetUnavailable.into())
    }
}
#[cfg(feature = "openpgp")]
impl rtk_webhooks::registration::RegistrationJournal for MailJournal<'_> {
    async fn declare(&self, payload: &rtk_proto::ControlPayload) -> rtk_webhooks::Result<()> {
        use rtk_broker::registration::DeclarationPublisher;
        let rtk_proto::ControlPayload::Domain { body, .. } = payload else {
            panic!("declaration");
        };
        let declaration: rtk_bridges::registration::Declaration =
            rtk_codec::from_slice(body).unwrap();
        self.0
            .publish(declaration.space, payload)
            .await
            .map(|_| ())
            .map_err(|e| rtk_webhooks::Error::new(e.outcome(), "publication"))
    }
    async fn remove(&self, _: &rtk_proto::AuthorityEvent) -> rtk_webhooks::Result<()> {
        Err(rtk_webhooks::Error::new(
            Outcome::CapabilityAbsent,
            "no removal journal in mailbox fixture",
        ))
    }
}

async fn bound_fixture(
    platform: &str,
    replies: Vec<(rtk_custodian::adapter::platform::Request, serde_json::Value)>,
) -> (
    tempfile::TempDir,
    rtk_bridges::transport::CustodianPlatform<Gate>,
    tokio::task::JoinHandle<()>,
) {
    let dir = rtk_testkit::private_tempdir().unwrap();
    let socket = dir.path().join("custodian.sock");
    let mut rng = SeededRng::from_u64(401);
    let registry = rtk_ipc::TokenRegistry::new();
    let token = Arc::new(registry.mint(&mut rng).unwrap());
    let listener = rtk_ipc::IpcListener::bind(
        &socket,
        rtk_ipc::PeerAuthorization::for_current_user(registry),
    )
    .await
    .unwrap();
    let transport = rtk_bridges::transport::CustodianPlatform::new(
        socket,
        token,
        rtk_net::Origin::parse("https://api.example.test").unwrap(),
        rtk_custodian::adapter::platform::Profile {
            platform: platform.into(),
            account: if platform == "email" {
                "bridge@example.test"
            } else {
                "account"
            }
            .into(),
            gateway: "https://github.com".into(),
            gateway_pin: [0; 32],
        },
        Gate {
            key: SigningKey::generate(&mut rng, KeyClass::Session),
        },
    );
    let task = tokio::spawn(async move {
        for (expected, body) in replies {
            let mut stream = listener
                .accept()
                .await
                .unwrap()
                .authenticate()
                .await
                .unwrap();
            let GateCall::Use(call) = rtk_codec::from_slice(&stream.recv().await.unwrap()).unwrap()
            else {
                panic!("use");
            };
            assert_eq!(
                call.content.as_ref().unwrap().as_slice(),
                expected.encode().unwrap()
            );
            assert_eq!(
                call.passport.statement.effect,
                rtk_proto::UseEffect::Internal
            );
            let bytes = serde_json::to_vec(&body).unwrap();
            let output = serde_json::to_vec(
                &serde_json::json!({"status":body["fixture_status"].as_u64().unwrap_or(200),"body":data_encoding::BASE64.encode(&bytes)}),
            )
            .unwrap();
            stream
                .send(
                    &rtk_codec::to_vec(&GateAnswer::Use(UseAnswer {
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
                    .unwrap(),
                )
                .await
                .unwrap();
        }
    });
    (dir, transport, task)
}

#[cfg(feature = "sms")]
#[tokio::test]
async fn twilio_bridge_cross_checks_created_time_sender_body_sid_and_direction() {
    use rtk_custodian::adapter::platform::Request;
    let url = "https://callback.example.test/inbound";
    let form = "MessageSid=message-17&From=%2B15551234567&Body=hello";
    let good = serde_json::json!({"sid":"message-17","from":"+15551234567","body":"hello","direction":"inbound","date_created":"Thu, 25 Feb 2021 15:02:10 +0000"});
    let cases = [
        ("", ""),
        ("sid", "another"),
        ("from", "another"),
        ("body", "changed"),
        ("direction", "outbound-api"),
        ("date_created", "Thu, 25 Feb 2010 15:02:10 +0000"),
    ];
    let mut replies = vec![];
    for (field, value) in cases {
        replies.push((
            Request::VerifyTwilio {
                url: url.into(),
                form: form.into(),
                signature: "test-proof".into(),
            },
            serde_json::json!({"valid":true}),
        ));
        let mut body = good.clone();
        if !field.is_empty() {
            body[field] = value.into();
        }
        replies.push((
            Request::TwilioMessage {
                sid: "message-17".into(),
            },
            body,
        ));
    }
    let (_dir, transport, server) = bound_fixture("twilio", replies).await;
    for (field, _) in cases {
        let event = transport
            .verify_twilio(
                &transport,
                SecretHandleId::from_bytes([1; 16]),
                "twilio/account",
                url.into(),
                form.into(),
                "test-proof".into(),
                Timestamp::from_millis(1_614_265_330_000),
            )
            .await;
        if field.is_empty() {
            let event = event.unwrap();
            assert_eq!(event.event_id(), "message-17");
            assert_eq!(event.message().unwrap().text, "hello");
        } else {
            assert_eq!(event.err().unwrap().outcome(), Outcome::SignatureInvalid);
        }
    }
    server.await.unwrap();
}

#[cfg(all(feature = "github", feature = "telegram"))]
#[tokio::test]
async fn authenticated_files_bind_github_attachment_urls_and_telegram_file_ids() {
    use rtk_bridges::ingest::AttachmentSource;
    use rtk_custodian::adapter::platform::Request;
    for platform in ["github", "telegram"] {
        let url = if platform == "github" {
            "https://github.com/user-attachments/assets/attachment"
        } else {
            "https://telegram.invalid/file/id%2Bwith%20space"
        };
        let request = if platform == "github" {
            Request::Download { url: url.into() }
        } else {
            Request::TelegramFile {
                file_id: "id+with space".into(),
            }
        };
        let (_dir, transport, server) =
            bound_fixture(platform, vec![(request, serde_json::json!("file content"))]).await;
        let source = rtk_bridges::transport::AuthenticatedFiles {
            transport: &transport,
            credential: SecretHandleId::from_bytes([1; 16]),
        };
        let bytes = source
            .fetch(&rtk_bridges::ingest::IncomingFile {
                url: url.into(),
                name: "attachment".into(),
                media_type: "application/octet-stream".into(),
            })
            .await
            .unwrap();
        assert_eq!(bytes.as_slice(), br#""file content""#);
        server.await.unwrap();
    }
}

#[cfg(feature = "github")]
#[tokio::test]
async fn authenticated_downloads_distinguish_retry_from_absence() {
    use rtk_bridges::ingest::AttachmentSource;
    use rtk_custodian::adapter::platform::Request;
    let file = rtk_bridges::ingest::IncomingFile {
        url: "https://github.com/user-attachments/assets/example".into(),
        name: "file".into(),
        media_type: "text/plain".into(),
    };
    let cases = [408, 425, 429, 500, 503, 404, 410];
    let replies = cases
        .iter()
        .map(|status| {
            (
                Request::Download {
                    url: file.url.clone(),
                },
                serde_json::json!({"fixture_status":status}),
            )
        })
        .collect();
    let (_dir, transport, server) = bound_fixture("github", replies).await;
    let source = rtk_bridges::transport::AuthenticatedFiles {
        transport: &transport,
        credential: SecretHandleId::from_bytes([1; 16]),
    };
    for status in cases {
        assert_eq!(
            source.fetch(&file).await.unwrap_err().0,
            if matches!(status, 404 | 410) {
                Outcome::NotFound
            } else {
                Outcome::TargetUnavailable
            }
        );
    }
    server.await.unwrap();
}
