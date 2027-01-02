//! What reaches the public doors: webhooks, chat platforms, the gateway, the local API and MCP.
use super::{Target, choice, message, pool, wait};
use ed25519_dalek::Signer;
use rtk_bridges::ingest::{Delivered, TeamsKeys, Verifier};
use rtk_types::{DurationMs, SecretHandleId, Timestamp};
use rtk_webhooks::{
    http_signatures,
    ingest::{IngestConfig, IngestRegistration, Placement, VerifiedProfile},
    signing::{self, Ed25519VerifyingKey, MacAdapter, MacInput, TrustedKey},
};
use zeroize::Zeroizing;

const NOW: Timestamp = Timestamp::from_millis(1_000_000);

pub fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "webhook-request",
            seeds: || {
                vec![
                    b"signature-input: rtk=(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-digest\");created=1000;expires=1100;keyid=\"key\";nonce=\"n\"\nsignature: rtk=:AAAA:\ncontent-digest: sha-256=:AAAA:\n\n{}".to_vec(),
                    b"webhook-id: event\nwebhook-timestamp: 1000\nwebhook-signature: v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n{\"type\":\"message\"}".to_vec(),
                ]
            },
            run: webhook,
        },
        Target {
            name: "webhook-record",
            seeds: || {
                vec![
                    b"thread:x kind:text".to_vec(),
                    b"1970-01-01T00:16:40Z".to_vec(),
                    br#"{"specversion":"1.0","id":"e","source":"s","type":"t","time":"1970-01-01T00:16:40Z","data":{}}"#.to_vec(),
                    b"v1,AAAA v1a,BBBB".to_vec(),
                ]
            },
            run: |input| {
                let text = String::from_utf8_lossy(input);
                let _ = text.parse::<rtk_webhooks::selector::Selector>();
                let _ = signing::parse_signature_header(&text);
                let _ = signing::parse_timestamp(&text);
                let _ = Ed25519VerifyingKey::from_prefixed(&text);
                let _ = rtk_webhooks::cloudevents::parse_timestamp(&text);
                let _ = rtk_webhooks::cloudevents::check_egress("e", input);
                let _ = rtk_webhooks::event::FrozenEvent::restore(input, [0; 32]);
                let _ = http_signatures::ReplayCache::restore(input, 8, NOW);
            },
        },
        Target {
            name: "bridge-event",
            seeds: || {
                [
                    &br#"_{"event_id":"e","team_id":"T","event":{"type":"message","ts":"1.2","channel":"C","user":"U","text":"hello","files":[{"url_private":"https://files.slack.com/a","name":"a"}]}}"#[..],
                    br#"_{"action":"created","repository":{"full_name":"owner/repo"},"comment":{"id":12,"user":{"id":7},"body":"![a](https://github.com/user-attachments/assets/a)"},"issue":{"number":3}}"#,
                    br#"_{"id":"interaction","guild_id":"guild","channel_id":"channel","member":{"user":{"id":"user"}},"data":{"name":"burn","options":[]}}"#,
                    br#"_{"data":{"id":"event","event_type":"message.received","occurred_at":"1970-01-01T00:16:40Z","payload":{"direction":"inbound","id":"sms","messaging_profile_id":"profile","from":{"phone_number":"+12025550100"},"text":"hello"}}}"#,
                    b"_payload=%7B%22type%22%3A%22block_actions%22%2C%22team%22%3A%7B%22id%22%3A%22T%22%7D%7D",
                ]
                .iter()
                .enumerate()
                .map(|(platform, seed)| {
                    let mut seed = seed.to_vec();
                    seed[0] = platform as u8 % 4;
                    seed
                })
                .collect()
            },
            run: platform_event,
        },
        Target {
            name: "bridge-teams",
            seeds: || {
                vec![
                    b"authorization: Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.e30.AAAA\n\n{\"type\":\"message\",\"id\":\"1\",\"serviceUrl\":\"https://smba.trafficmanager.net/teams/\"}".to_vec(),
                    br#"{"keys":[{"kty":"RSA","kid":"k","n":"AQAB","e":"AQAB","endorsements":["msteams"]}]}"#.to_vec(),
                ]
            },
            run: teams,
        },
        Target {
            name: "bridge-mail",
            seeds: || {
                vec![
                    b"From: Member <member@example.test>\r\nMessage-ID: <1@example.test>\r\nIn-Reply-To: <0@example.test>\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhello=20there\r\n--b\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n--b--\r\n".to_vec(),
                    b"From: member@example.test\r\nContent-Type: multipart/signed; boundary=s; protocol=\"application/pgp-signature\"\r\n\r\n--s\r\n\r\nhello\r\n--s\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\n--s--\r\n".to_vec(),
                ]
            },
            run: |input| {
                let _ = rtk_bridges::email::ReceivedMail::parse(input);
            },
        },
        Target {
            name: "bridge-voice",
            seeds: || {
                vec![
                    br#"{"event":"start","streamSid":"MZ1","start":{"streamSid":"MZ1","callSid":"CA1","mediaFormat":{"encoding":"audio/x-mulaw","sampleRate":8000,"channels":1}}}"#.to_vec(),
                    br#"{"event":"media","streamSid":"MZ1","media":{"payload":"AAAA"}}"#.to_vec(),
                    b"AccountSid=AC1&CallSid=CA1&CallStatus=ringing&Direction=inbound&From=%2B1&To=%2B2".to_vec(),
                ]
            },
            run: |input| {
                let text = String::from_utf8_lossy(input);
                let _ = rtk_bridges::voice::twilio_event(&text, "AC1");
                let _ = rtk_bridges::voice::Frame::parse(&text);
                for mut stream in [None, Some("MZ1".to_owned())] {
                    let _ = rtk_bridges::voice::Frame::twilio(&text, &mut stream);
                }
            },
        },
        Target {
            name: "bridge-answer",
            seeds: || {
                vec![
                    b"\x01{\"ok\":true,\"ts\":\"1.2\"}".to_vec(),
                    b"\x04{\"data\":{\"id\":\"a\"}}".to_vec(),
                    b"\x02{\"bridge_parts\":[\"1\",\"2\"]}".to_vec(),
                ]
            },
            run: |input| {
                use rtk_bridges::Platform::*;
                let platforms = [
                    Email, Slack, Github, Discord, Sms, Teams, Voice, Matrix, Telegram,
                ];
                let (platform, body) = choice(input, platforms.len());
                let _ = rtk_bridges::outbound::post_id(platforms[platform], body);
                let _ = rtk_bridges::ingest::github_files(&String::from_utf8_lossy(body));
            },
        },
        Target {
            name: "gateway-request",
            seeds: || {
                vec![
                    b"authorization: Bearer AAAA\n\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read\",\"arguments\":{}}}".to_vec(),
                ]
            },
            run: |input| {
                let (headers, body) = message(input);
                let _ = rtk_gateway::parse_authorization(&headers);
                let _ = rtk_gateway::parse_rpc(&body);
            },
        },
        Target {
            name: "local-api",
            seeds: || {
                (0..rtk_api::OperationId::ALL.len())
                    .map(|operation| [&[operation as u8][..], b"{}"].concat())
                    .chain([
                        b"\x00{\"operation\":\"daemon.status\",\"arguments\":{}}".to_vec(),
                        b"\x00{\"schema\":\"x\",\"outcome\":\"completed\",\"result\":{}}".to_vec(),
                    ])
                    .collect()
            },
            run: |input| {
                let operations = rtk_api::OperationId::ALL;
                let (operation, body) = choice(input, operations.len());
                let spec = operations[operation].spec();
                let _ = spec.decode_request(body);
                // A daemon's answer is as foreign to its client as the request is to the daemon.
                let _ = spec.validate_response(body);
                let _ = rtk_api::Request::from_json(body);
            },
        },
        Target {
            name: "mcp-message",
            seeds: || {
                [
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"a","version":"1"}}}"#,
                    r#"{"jsonrpc":"2.0","id":"2","method":"tools/list"}"#,
                    r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"preflight","arguments":{"action":{}},"_meta":{"progressToken":1}}}"#,
                    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                ]
                .map(|seed| seed.as_bytes().to_vec())
                .to_vec()
            },
            run: |input| {
                // Without a daemon every accepted call ends in a refusal of its own.
                let _ = wait(rtk_mcp::McpServer::new(None).handle(input));
            },
        },
    ]
}

/// A custodian that finds every tag right, so that the parsers behind the check are reached.
struct Genuine;
impl MacAdapter for Genuine {
    async fn sign_webhook(
        &self,
        _: SecretHandleId,
        _: &str,
        _: &str,
        _: &[u8],
    ) -> rtk_webhooks::Result<[u8; 32]> {
        Ok([0; 32])
    }
    async fn verify(
        &self,
        _: SecretHandleId,
        input: MacInput<'_>,
        _: &[u8],
    ) -> rtk_webhooks::Result<bool> {
        input.signed_bytes()?;
        Ok(true)
    }
}

fn registration(profile: VerifiedProfile, key: TrustedKey) -> IngestRegistration {
    IngestRegistration::new(
        IngestConfig {
            id: rtk_types::RegistrationId::from_bytes([1; 16]),
            registrant: rtk_types::PrincipalId::from_bytes([2; 16]),
            device: rtk_types::DeviceId::from_bytes([3; 16]),
            space: rtk_types::SpaceId::from_bytes([4; 16]),
            capability: rtk_proto::CapabilityRef(vec![5; 32]),
            origin: "https://member.example".into(),
        },
        profile,
        Placement::Member {
            member_controlled_domain: true,
            tls_passthrough: true,
            host_holds_secret: false,
        },
        false,
        Ok(()),
        DurationMs::from_days(30),
        vec![key],
    )
    .unwrap()
}

fn shared_secret() -> TrustedKey {
    TrustedKey::CompatHmac(SecretHandleId::from_bytes([6; 16]))
}

fn webhook(input: &[u8]) {
    let (headers, body) = message(input);
    let key = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
    let pinned = Ed25519VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap();
    let _ = http_signatures::verify(
        &http_signatures::Request {
            method: &http::Method::POST,
            uri: &http::Uri::from_static("https://sink.example/hook?a=b"),
            headers: &headers,
            body: &body,
        },
        "key",
        pinned,
        http_signatures::Policy::default(),
        &mut http_signatures::ReplayCache::new(8).unwrap(),
        NOW,
    );
    let standard = VerifiedProfile::standard_symmetric("source".into()).unwrap();
    let _ = wait(registration(standard, shared_secret()).verify(
        &headers,
        Zeroizing::new(body),
        NOW,
        &Genuine,
        pool(),
    ));
}

/// The first byte names the platform. The input is the body, which that platform signed.
fn platform_event(input: &[u8]) {
    let (platform, body) = choice(input, 4);
    let key = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
    let signature = |prefix: &str| key.sign(&[prefix.as_bytes(), body].concat()).to_bytes();
    let tag = "0".repeat(64);
    let (source, verifier, signed) = match platform {
        0 => (
            "slack/team",
            Verifier::Slack {
                signing_secret: SecretHandleId::from_bytes([1; 16]),
            },
            [
                ("x-slack-request-timestamp", "1000".to_owned()),
                ("x-slack-signature", format!("v0={tag}")),
            ],
        ),
        1 => (
            "github/owner/repo",
            Verifier::Github {
                registration: Box::new(registration(
                    VerifiedProfile::github("github/owner/repo".into()).unwrap(),
                    shared_secret(),
                )),
            },
            [
                ("x-hub-signature-256", format!("sha256={tag}")),
                ("x-github-delivery", "1".to_owned()),
            ],
        ),
        2 => (
            "discord",
            Verifier::Discord {
                key: key.verifying_key().to_bytes(),
            },
            [
                ("x-signature-timestamp", "1000".to_owned()),
                (
                    "x-signature-ed25519",
                    data_encoding::HEXLOWER.encode(&signature("1000")),
                ),
            ],
        ),
        _ => (
            "telnyx/profile",
            Verifier::Telnyx {
                registration: Box::new(registration(
                    VerifiedProfile::telnyx("telnyx/profile".into()).unwrap(),
                    TrustedKey::Ed25519(
                        Ed25519VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap(),
                    ),
                )),
            },
            [
                ("telnyx-timestamp", "1000".to_owned()),
                (
                    "telnyx-signature-ed25519",
                    data_encoding::BASE64.encode(&signature("1000|")),
                ),
            ],
        ),
    };
    let headers = signed
        .into_iter()
        .map(|(name, value)| (http::HeaderName::from_static(name), value.parse().unwrap()))
        .collect();
    let body = Zeroizing::new(body.to_vec());
    let judged = wait(verifier.judge(source, &headers, body, NOW, &Genuine, pool()));
    if let Ok(Delivered::Event(event)) = judged {
        let _ = event.message();
        let _ = event.files();
    }
}

fn teams(input: &[u8]) {
    let published = |keys: &[u8]| {
        TeamsKeys::from_published_keys("https://issuer.example".into(), "bot".into(), keys)
    };
    let _ = published(input);
    // One RSA key of 2048 bits, whose signatures nobody can make here.
    let modulus = data_encoding::BASE64URL_NOPAD.encode(&[0xc1; 256]);
    let keys = serde_json::json!({"keys":[{"kty":"RSA","kid":"k","n":modulus,"e":"AQAB","endorsements":["msteams"]}]});
    if let Ok(keys) = published(keys.to_string().as_bytes()) {
        let (headers, body) = message(input);
        let verifier = Verifier::Teams(keys);
        let body = Zeroizing::new(body);
        let _ = wait(verifier.judge("teams", &headers, body, NOW, &Genuine, pool()));
    }
}
