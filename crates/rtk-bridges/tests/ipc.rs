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
