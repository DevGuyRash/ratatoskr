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
            let body = match platform {
                "matrix-encrypted" => {
                    serde_json::json!({"next_batch":"cursor-2","rooms":{"join":{"room":{"timeline":{"events":[{"type":"m.room.encrypted"}]}}}}})
                }
                "matrix" => {
                    serde_json::json!({"next_batch":"cursor-1","rooms":{"join":{"room":{"timeline":{"events":[{"event_id":"event-1","type":"m.room.message","sender":"human","origin_server_ts":1000000,"content":{"msgtype":"m.file","body":"note.txt","url":"mxc://matrix.example/asset","info":{"mimetype":"text/plain"}}}]}}}}})
                }
                "telegram" => {
                    serde_json::json!({"ok":true,"result":[{"update_id":7,"message":{"message_id":3,"date":1000,"from":{"id":8,"is_bot":false},"chat":{"id":-99},"document":{"file_id":"file-1","file_name":"note.txt","mime_type":"text/plain"}}}]})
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
        };
        let client = async {
            let handle = SecretHandleId::from_bytes([3; 16]);
            if platform == "matrix-encrypted" {
                assert_eq!(
                    transport
                        .poll(handle, "platform/test", "workspace", None, now)
                        .await
                        .err()
                        .unwrap()
                        .outcome(),
                    Outcome::CapabilityAbsent
                );
                return;
            }
            let event = if platform == "slack" {
                transport
                    .receive(handle, "slack/team", None, None, now)
                    .await
                    .unwrap()
                    .event
            } else {
                let batch = transport
                    .poll(handle, "platform/test", "workspace", None, now)
                    .await
                    .unwrap();
                assert_eq!(batch.events.len(), 1);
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
