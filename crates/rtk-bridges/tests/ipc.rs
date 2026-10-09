#![cfg(all(unix, feature = "slack"))]
use rtk_bridges::{
    Platform,
    outbound::{PlatformRequest, PlatformTransport},
    transport::{CustodianHttp, UseAuthorizer},
};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_custodian::{
    protocol::{GateAnswer, GateCall, GateFacts, UseAnswer, UseCall},
    sidecar::{HttpOutput, HttpUse},
};
use rtk_proto::{Signed, UseRequest, UseResult};
use rtk_types::*;
use std::sync::Arc;

struct Gate {
    key: SigningKey,
}
impl UseAuthorizer for Gate {
    async fn authorize(
        &self,
        handle: SecretHandleId,
        request: HttpUse,
        permit: &rtk_sdk::EffectPermit,
    ) -> rtk_bridges::Result<UseCall> {
        let encoded = request.encode().unwrap();
        Ok(UseCall {
            passport: Signed::sign(
                UseRequest {
                    handle,
                    use_name: "http-header".into(),
                    parameters: rtk_codec::to_vec(&rtk_crypto::sha256(&encoded)).unwrap(),
                    space: permit.space,
                    request_id: permit.request,
                    effect: permit.custodian_effect(),
                    clause: "platform".into(),
                    nonce: [6; 32],
                    cell_key: self.key.verifying_key(),
                    attestation: vec![],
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
            },
            content: Some(encoded.into()),
            register: None,
        })
    }
}
#[tokio::test]
async fn http_bridge_passes_only_handles_and_journal_context_over_authenticated_ipc() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("custodian.sock");
    let mut rng = SeededRng::from_u64(10);
    let registry = rtk_ipc::TokenRegistry::new();
    let token = Arc::new(registry.mint(&mut rng).unwrap());
    let signer = SigningKey::generate(&mut rng, KeyClass::Session);
    let public = signer.verifying_key();
    let listener = rtk_ipc::UnixIpcListener::bind(
        &socket,
        rtk_ipc::PeerAuthorization::for_current_user(registry),
    )
    .await
    .unwrap();
    let transport = CustodianHttp::new(
        socket,
        token,
        rtk_net::Origin::parse("https://slack.example.test").unwrap(),
        Platform::Slack,
        Gate { key: signer },
    )
    .unwrap();
    let permit = rtk_sdk::EffectPermit {
        class: rtk_proto::ExternalClass::E3,
        space: SpaceId::from_bytes([1; 16]),
        request: RequestId::from_bytes([2; 16]),
        effect: EffectId::from_bytes([3; 32]),
        attempt: AttemptId::from_bytes([4; 16]),
        ext_key: rtk_proto::ExtKey([5; 32]),
        claim_generation: Generation(1),
        executor: DeviceId::from_bytes([6; 16]),
        disclosure: Some(rtk_proto::LedgerId([7; 16])),
    };
    let handle = SecretHandleId::from_bytes([8; 16]);
    let server = async {
        let mut stream = listener
            .accept()
            .await
            .unwrap()
            .authenticate()
            .await
            .unwrap();
        let bytes = stream.recv().await.unwrap();
        let request: GateCall = rtk_codec::from_slice(&bytes).unwrap();
        let GateCall::Use(call) = request else {
            panic!("use only")
        };
        call.passport.verify(&public).unwrap();
        assert_eq!(call.passport.statement.handle, handle);
        assert_eq!(call.passport.statement.effect, permit.custodian_effect());
        let http: HttpUse = rtk_codec::from_slice(call.content.as_ref().unwrap()).unwrap();
        assert_eq!(http.origin, "https://slack.example.test");
        assert_eq!(http.path, "/api/chat.postMessage");
        assert_eq!(http.headers[0].1, format!("Bearer {}", http.placeholder));
        assert!(http.body == br#"{"channel":"C","text":"notice"}"#);
        let answer = GateAnswer::Use(UseAnswer {
            result: UseResult::Done {
                output: rtk_codec::to_vec(&HttpOutput {
                    status: 200,
                    headers: vec![],
                    body: br#"{"ok":true,"ts":"post"}"#.to_vec(),
                })
                .unwrap(),
                echo_detected: false,
                ledger_ordinal: 1,
            },
            ledger: None,
            reserve: None,
        });
        stream
            .send(&rtk_codec::to_vec(&answer).unwrap())
            .await
            .unwrap();
    };
    let client = async {
        let response = transport
            .send(
                handle,
                PlatformRequest {
                    method: "POST".into(),
                    path: "/api/chat.postMessage".into(),
                    content_type: "application/json".into(),
                    body: br#"{"channel":"C","text":"notice"}"#.to_vec(),
                },
                &permit,
            )
            .await;
        assert!(matches!(response, rtk_sdk::CallResult::Done(_)));
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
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
            },
            content: Some(request.encode().unwrap().into()),
            register: None,
        })
    }
}
#[cfg(all(feature = "matrix", feature = "telegram"))]
#[tokio::test]
async fn authenticated_polling_maps_platform_users_files_commands_and_matrix_gate() {
    use rtk_bridges::transport::CustodianPlatform;
    use rtk_custodian::adapter::platform::Profile;
    for platform in ["matrix", "matrix-encrypted", "telegram", "slack"] {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("custodian.sock");
        let mut rng = SeededRng::from_u64(301);
        let registry = rtk_ipc::TokenRegistry::new();
        let token = Arc::new(registry.mint(&mut rng).unwrap());
        let signer = SigningKey::generate(&mut rng, KeyClass::Session);
        let public = signer.verifying_key();
        let listener = rtk_ipc::UnixIpcListener::bind(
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
            for event_index in 0..if platform == "slack" { 2 } else { 1 } {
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
                        if event_index == 0 {
                            None
                        } else {
                            Some("echo-envelope")
                        }
                    );
                }
                let body = match platform {
                    "matrix-encrypted" => {
                        serde_json::json!({"next_batch":"cursor-2","rooms":{"join":{"room":{"timeline":{"events":[{"type":"m.room.encrypted"}]}}}}})
                    }
                    "matrix" => {
                        serde_json::json!({"next_batch":"cursor-1","rooms":{"join":{"room":{"timeline":{"events":[{"type":"m.room.encrypted"},{"type":"m.room.message","content":{"url":"https://evil.test/file"}},{"event_id":"event-1","type":"m.room.message","sender":"human","origin_server_ts":1000000,"content":{"msgtype":"m.file","body":"note.txt","url":"mxc://matrix.example/asset","info":{"mimetype":"text/plain"}}}]}}}}})
                    }
                    "telegram" => {
                        serde_json::json!({"ok":true,"result":[{"update_id":6,"message":{"from":{"id":8},"document":{}}},{"update_id":7,"message":{"message_id":3,"date":1000,"from":{"id":8,"is_bot":false},"chat":{"id":-99},"document":{"file_id":"file-1","file_name":"note.txt","mime_type":"text/plain"}}}]})
                    }
                    _ if event_index == 0 => {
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
                    .poll(handle, "platform/test", "workspace", None, now)
                    .await
                    .unwrap();
                assert!(batch.events.is_empty());
                assert_eq!(batch.next_cursor, "cursor-2");
                assert_eq!(batch.skipped, vec![Outcome::CapabilityAbsent]);
                return;
            }
            let event = if platform == "slack" {
                let skipped = transport
                    .receive(handle, "slack/team", None, None, now)
                    .await
                    .unwrap();
                assert_eq!(
                    skipped.event.err().unwrap().outcome(),
                    Outcome::PolicyDenied
                );
                transport
                    .receive(
                        handle,
                        "slack/team",
                        skipped.acknowledge,
                        skipped.cursor,
                        now,
                    )
                    .await
                    .unwrap()
                    .event
                    .unwrap()
            } else {
                let batch = transport
                    .poll(handle, "platform/test", "workspace", None, now)
                    .await
                    .unwrap();
                assert_eq!(batch.events.len(), 1);
                assert_eq!(
                    batch.skipped.len(),
                    if platform == "matrix" { 2 } else { 1 }
                );
                assert_eq!(
                    batch.next_cursor,
                    if platform == "matrix" {
                        "cursor-1"
                    } else {
                        "8"
                    }
                );
                batch.events.into_iter().next().unwrap()
            };
            let message = event.message().unwrap();
            assert_eq!(message.trust, rtk_bridges::ingest::Trust::BridgeAsserted);
            assert!(!message.can_approve());
            assert_eq!(message.wake(), WakeLevel::None);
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

#[cfg(feature = "openpgp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_mail_replayed_under_a_new_uid_has_one_sdk_receipt() {
    use pgp::{
        composed::{KeyType, SecretKeyParamsBuilder},
        types::{KeyDetails, Password},
    };
    use rtk_bridges::{
        email::BoundEmailSigner, ingest::Ingest, store::BridgeStore, transport::CustodianPlatform,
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
    let dir = tempfile::tempdir().unwrap();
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
        namespace: "bridge@example.test".into(),
        target: "human@example.test".into(),
        placement: rtk_labels::inventory::Placement::EndpointLocal,
        expires: pki.now().saturating_add(DurationMs::from_hours(1)),
    };
    let mut milestones = rtk_bridges::platform::Milestones::default();
    milestones
        .record(rtk_bridges::platform::Milestone {
            platform: Platform::Email,
            stage: rtk_bridges::platform::Stage::IngestMirror,
            test_record: "mail pipeline".into(),
            at: pki.now(),
        })
        .unwrap();
    let checks = RegistrationChecks {
        caller: member.principal,
        authority: Ok(()),
        space_policy: Ok(()),
        approval: Ok(()),
        approved_text: Some(config.approval_text()),
        locked: false,
        private_repository: true,
    };
    let _mail_registration = Registration::create(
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
    let listener = rtk_ipc::UnixIpcListener::bind(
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
        for uid in [1, 2] {
            let mut stream = listener
                .accept()
                .await
                .unwrap()
                .authenticate()
                .await
                .unwrap();
            let call: GateCall = rtk_codec::from_slice(&stream.recv().await.unwrap()).unwrap();
            assert!(matches!(call, GateCall::Use(_)));
            let mime = format!(
                "From: envelope{uid}@example.test\r\nSubject: outer {uid}\r\nContent-Type: multipart/signed; boundary=\"signed\"; protocol=\"application/pgp-signature\"\r\n\r\n--signed\r\n{}\r\n--signed\r\nContent-Type: application/pgp-signature\r\n\r\n{signature}\r\n--signed--\r\n",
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
        for uid in [1, 2] {
            let event = transport
                .receive_mail(
                    SecretHandleId::from_bytes([9; 16]),
                    "INBOX".into(),
                    uid - 1,
                    Some(42),
                    false,
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(event.uid, uid);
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
