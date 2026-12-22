use rtk_bridges::ingest::*;
use rtk_crypto::ComputePool;
#[cfg(feature = "teams")]
use rtk_crypto::SeededRng;
use rtk_types::{HasOutcome, Outcome, SecretHandleId, Timestamp};
use rtk_webhooks::signing::{MacAdapter, MacInput};
use std::sync::Arc;
use zeroize::Zeroizing;

fn pool() -> Arc<ComputePool> {
    Arc::new(ComputePool::new(2.try_into().unwrap(), 16.try_into().unwrap()).unwrap())
}
struct Mac;
impl MacAdapter for Mac {
    async fn sign_webhook(
        &self,
        _: SecretHandleId,
        _: &str,
        _: &str,
        _: &[u8],
        _: rtk_delivery::CallPermit,
    ) -> rtk_webhooks::Result<[u8; 32]> {
        Err(rtk_webhooks::Error::new(
            Outcome::CapabilityAbsent,
            "not used",
        ))
    }
    async fn verify(
        &self,
        _: SecretHandleId,
        input: MacInput<'_>,
        tag: &[u8],
    ) -> rtk_webhooks::Result<bool> {
        Ok(rtk_crypto::verify_hmac_sha256(&[9; 32], &input.signed_bytes()?, tag).is_ok())
    }
}
#[cfg(feature = "slack")]
#[tokio::test]
async fn slack_request_signatures_replay_window_and_bot_origin_are_enforced() {
    let verifier = Verifier::Slack {
        signing_secret: SecretHandleId::from_bytes([1; 16]),
    };
    let now = Timestamp::from_millis(1_000_000);
    let pool = pool();
    let body=br#"{"event_id":"event-1","team_id":"team","event":{"user":"human","channel":"channel","ts":"1.5","text":"hello"}}"#;
    let mut headers = http::HeaderMap::new();
    headers.insert("x-slack-request-timestamp", "1000".parse().unwrap());
    let bytes = [b"v0:1000:".as_slice(), body].concat();
    headers.insert(
        "x-slack-signature",
        format!(
            "v0={}",
            data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&[9; 32], &bytes))
        )
        .parse()
        .unwrap(),
    );
    assert_eq!(
        verifier
            .verify(
                "slack/team",
                &headers,
                Zeroizing::new(body.to_vec()),
                now,
                &Mac,
                &pool
            )
            .await
            .unwrap()
            .event_id(),
        "event-1"
    );
    assert_eq!(
        verifier
            .verify(
                "slack/team",
                &headers,
                Zeroizing::new(b"{}".to_vec()),
                now,
                &Mac,
                &pool
            )
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::SignatureInvalid
    );
    assert!(
        verifier
            .verify(
                "slack/team",
                &headers,
                Zeroizing::new(body.to_vec()),
                Timestamp::from_millis(2_000_000),
                &Mac,
                &pool
            )
            .await
            .is_err()
    );
    let bot = br#"{"event_id":"event-2","event":{"bot_id":"bridge","ts":"1.6"}}"#;
    let bytes = [b"v0:1000:".as_slice(), bot].concat();
    headers.insert(
        "x-slack-signature",
        format!(
            "v0={}",
            data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&[9; 32], &bytes))
        )
        .parse()
        .unwrap(),
    );
    assert_eq!(
        verifier
            .verify(
                "slack/team",
                &headers,
                Zeroizing::new(bot.to_vec()),
                now,
                &Mac,
                &pool
            )
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
}
#[cfg(feature = "github")]
#[tokio::test]
async fn github_dedup_key_uses_signed_body_and_not_the_unsigned_delivery_header() {
    use rtk_webhooks::{
        ingest::{IngestConfig, IngestRegistration, Placement, VerifiedProfile},
        signing::TrustedKey,
    };
    let registration = IngestRegistration::new(
        IngestConfig {
            id: rtk_types::RegistrationId::from_bytes([1; 16]),
            registrant: rtk_types::PrincipalId::from_bytes([2; 16]),
            device: rtk_types::DeviceId::from_bytes([3; 16]),
            space: rtk_types::SpaceId::from_bytes([4; 16]),
            capability: rtk_proto::CapabilityRef(vec![5; 32]),
            origin: "https://member.example.test".into(),
        },
        VerifiedProfile::github("github/owner/repo".into()).unwrap(),
        Placement::Member {
            member_controlled_domain: true,
            tls_passthrough: true,
            host_holds_secret: false,
        },
        false,
        Ok(()),
        rtk_types::DurationMs::from_days(30),
        vec![TrustedKey::CompatHmac(SecretHandleId::from_bytes([6; 16]))],
    )
    .unwrap();
    let verifier = Verifier::Github {
        registration: Box::new(registration),
    };
    let body=br#"{"action":"created","repository":{"full_name":"owner/repo"},"comment":{"id":12,"user":{"id":7},"body":"hello"},"issue":{"number":3}}"#;
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "x-hub-signature-256",
        format!(
            "sha256={}",
            data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&[9; 32], body))
        )
        .parse()
        .unwrap(),
    );
    headers.insert("x-github-delivery", "unsigned-1".parse().unwrap());
    let pool = pool();
    let first = verifier
        .verify(
            "github/owner/repo",
            &headers,
            Zeroizing::new(body.to_vec()),
            Timestamp::from_millis(1000),
            &Mac,
            &pool,
        )
        .await
        .unwrap();
    headers.insert("x-github-delivery", "unsigned-2".parse().unwrap());
    let second = verifier
        .verify(
            "github/owner/repo",
            &headers,
            Zeroizing::new(body.to_vec()),
            Timestamp::from_millis(2000),
            &Mac,
            &pool,
        )
        .await
        .unwrap();
    for action in ["edited", "deleted", "unknown"] {
        let mut json: serde_json::Value = serde_json::from_slice(body).unwrap();
        json["action"] = action.into();
        let bytes = serde_json::to_vec(&json).unwrap();
        let mut headers = headers.clone();
        headers.insert(
            "x-hub-signature-256",
            format!(
                "sha256={}",
                data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&[9; 32], &bytes))
            )
            .parse()
            .unwrap(),
        );
        assert_eq!(
            verifier
                .verify(
                    "github/owner/repo",
                    &headers,
                    Zeroizing::new(bytes),
                    Timestamp::from_millis(1000),
                    &Mac,
                    &pool
                )
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::PolicyDenied
        );
    }
    assert_eq!(first.event_id(), second.event_id());
    assert!(
        verifier
            .verify(
                "github/owner/repo",
                &headers,
                Zeroizing::new(b"forged".to_vec()),
                Timestamp::from_millis(1000),
                &Mac,
                &pool
            )
            .await
            .is_err()
    );
}
#[cfg(feature = "discord")]
#[tokio::test]
async fn discord_interactions_require_the_pinned_ed25519_key_and_fresh_timestamp() {
    use ed25519_dalek::Signer;
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let verifier = Verifier::Discord {
        key: key.verifying_key().to_bytes(),
    };
    let body=br#"{"id":"interaction","guild_id":"guild","channel_id":"channel","member":{"user":{"id":"user"}},"data":{"name":"burn","options":[]}}"#;
    let mut headers = http::HeaderMap::new();
    headers.insert("x-signature-timestamp", "1000".parse().unwrap());
    let signed = [b"1000".as_slice(), body].concat();
    headers.insert(
        "x-signature-ed25519",
        data_encoding::HEXLOWER
            .encode(&key.sign(&signed).to_bytes())
            .parse()
            .unwrap(),
    );
    let pool = pool();
    assert!(
        verifier
            .verify(
                "discord",
                &headers,
                Zeroizing::new(body.to_vec()),
                Timestamp::from_millis(1_000_000),
                &Mac,
                &pool
            )
            .await
            .is_ok()
    );
    assert!(
        verifier
            .verify(
                "discord",
                &headers,
                Zeroizing::new(b"{}".to_vec()),
                Timestamp::from_millis(1_000_000),
                &Mac,
                &pool
            )
            .await
            .is_err()
    );
}
#[cfg(feature = "teams")]
#[tokio::test]
async fn teams_verifies_rs256_published_keys_audience_issuer_and_expiry() {
    use rsa::{
        signature::{SignatureEncoding, Signer},
        traits::PublicKeyParts,
    };
    let key = rsa::RsaPrivateKey::new(&mut SeededRng::from_u64(19), 2048).unwrap();
    let b64 = |v: &[u8]| data_encoding::BASE64URL_NOPAD.encode(v);
    use serde_json::json;
    let key_description = json!({
        "kty":"RSA","kid":"provider","use":"sig","key_ops":["verify"],"alg":"RS256",
        "endorsements":["msteams","skype"],"n":b64(&key.n().to_bytes_be()),"e":b64(&key.e().to_bytes_be())
    });
    let published = |keys: Vec<serde_json::Value>| {
        TeamsKeys::from_published_keys(
            "https://api.botframework.com".into(),
            "bot-id".into(),
            &serde_json::to_vec(&json!({"keys": keys})).unwrap(),
        )
    };
    for (field, value) in [
        ("endorsements", json!(["telephony"])),
        ("endorsements", json!(null)),
        ("use", json!("enc")),
        ("alg", json!("PS256")),
        ("key_ops", json!(["encrypt"])),
    ] {
        let mut other = key_description.clone();
        other[field] = value;
        assert!(
            matches!(published(vec![other]), Err(error) if error.outcome() == Outcome::SignatureInvalid)
        );
    }
    // A typical provider set includes hundreds of unrelated keys and certificates.
    let filler = json!({"kty":"RSA", "endorsements":["telephony"], "x5c":["A".repeat(3500)]});
    let mut keys = vec![filler; 221];
    assert!(
        matches!(published(vec![key_description.clone();3]),Err(error) if error.outcome()==Outcome::SignatureInvalid)
    );
    let mut unusable = key_description.clone();
    unusable["kid"] = json!("other");
    unusable["n"] = json!("invalid");
    keys.push(unusable);
    keys.push(key_description);
    let verifier = Verifier::Teams(published(keys).unwrap());
    let claims = json!({"iss":"https://api.botframework.com","aud":"bot-id","serviceurl":"https://teams.example.test/region/","nbf":701,"exp":1299});
    let sign = |claims: &serde_json::Value,
                signer: &rsa::pkcs1v15::SigningKey<rsa::sha2::Sha256>| {
        let jwt = format!(
            "{}.{}",
            b64(br#"{"alg":"RS256","kid":"provider"}"#),
            b64(&serde_json::to_vec(claims).unwrap())
        );
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "authorization",
            format!(
                "Bearer {jwt}.{}",
                b64(&signer.sign(jwt.as_bytes()).to_bytes())
            )
            .parse()
            .unwrap(),
        );
        headers
    };
    let signer = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(key);
    let headers = sign(&claims, &signer);
    let body = br#"{"id":"activity","type":"message","channelId":"msteams","serviceUrl":"https://teams.example.test/region/","channelData":{"tenant":{"id":"tenant"}},"from":{"id":"human"},"conversation":{"id":"channel"},"text":"human text","attachments":[{"contentType":"text/html","content":"<b>human text</b>"},{"contentType":"application/vnd.microsoft.card.adaptive","content":{}},{"contentType":"text/plain","name":"notes.txt","contentUrl":"https://sharepoint.example.test/sites/team/notes.txt"}]}"#;
    let pool = pool();
    let unpublished = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(
        rsa::RsaPrivateKey::new(&mut SeededRng::from_u64(21), 2048).unwrap(),
    );
    for (field, value) in [
        ("iss", json!("https://other.example.test")),
        ("aud", json!("different-bot")),
        ("serviceurl", json!(null)),
        ("serviceUrl", json!("https://other.example.test/")),
        ("nbf", json!("701")),
        ("nbf", json!(701.5)),
        ("serviceurl", json!("http://teams.example.test/region/")),
        ("unpublished", json!(true)),
    ] {
        let mut changed = claims.clone();
        let mut activity: serde_json::Value = serde_json::from_slice(body).unwrap();
        if value.is_null() {
            changed.as_object_mut().unwrap().remove(field);
        } else if field != "unpublished" {
            changed[field] = value.clone();
            if field == "serviceurl" {
                activity["serviceUrl"] = value;
            }
        }
        let headers = sign(
            &changed,
            if field == "unpublished" {
                &unpublished
            } else {
                &signer
            },
        );
        let result = verifier
            .verify(
                "teams",
                &headers,
                Zeroizing::new(serde_json::to_vec(&activity).unwrap()),
                Timestamp::from_millis(1_000_000),
                &Mac,
                &pool,
            )
            .await;
        assert!(
            matches!(result,Err(error) if error.outcome()==Outcome::SignatureInvalid),
            "{field}"
        );
    }
    for (field, value) in [
        ("serviceUrl", json!("https://teams.example.test/other/")),
        ("serviceUrl", json!("http://teams.example.test/region/")),
        ("serviceUrl", json!(null)),
        ("channelId", json!("skype")),
        ("channelId", json!(null)),
    ] {
        let mut changed: serde_json::Value = serde_json::from_slice(body).unwrap();
        changed[field] = value;
        let result = verifier
            .verify(
                "teams",
                &headers,
                Zeroizing::new(serde_json::to_vec(&changed).unwrap()),
                Timestamp::from_millis(1_000_000),
                &Mac,
                &pool,
            )
            .await;
        assert!(matches!(result,Err(error) if error.outcome() == Outcome::SignatureInvalid));
    }
    for kind in ["conversationUpdate", "typing", "invoke"] {
        let mut changed: serde_json::Value = serde_json::from_slice(body).unwrap();
        changed["type"] = json!(kind);
        let rejected = verifier
            .verify(
                "teams",
                &headers,
                Zeroizing::new(serde_json::to_vec(&changed).unwrap()),
                Timestamp::from_millis(1_000_000),
                &Mac,
                &pool,
            )
            .await;
        assert!(matches!(rejected,Err(error) if error.outcome()==Outcome::PolicyDenied));
    }
    let mut action: serde_json::Value = serde_json::from_slice(body).unwrap();
    action["type"] = json!("invoke");
    action["value"] = json!({"reply":"yes"});
    let event = verifier
        .verify(
            "teams",
            &headers,
            Zeroizing::new(serde_json::to_vec(&action).unwrap()),
            Timestamp::from_millis(1_000_000),
            &Mac,
            &pool,
        )
        .await
        .unwrap();
    let operation = event.message().unwrap().operation.unwrap();
    assert_eq!(operation.name, "teams.action");
    assert_eq!(operation.args["reply"], "yes");
    let verified = verifier
        .verify(
            "teams",
            &headers,
            Zeroizing::new(body.to_vec()),
            Timestamp::from_millis(1_000_000),
            &Mac,
            &pool,
        )
        .await
        .unwrap();
    assert_eq!(verified.message().unwrap().text, "human text");
    let files = verified.files().unwrap();
    assert_eq!(files.len(), 3);
    assert!(matches!(
        &files[0],
        Err(error) if error.outcome() == Outcome::CapabilityAbsent
    ));
    assert!(matches!(
        &files[1],
        Err(error) if error.outcome() == Outcome::CapabilityAbsent
    ));
    assert_eq!(
        files[2].as_ref().unwrap().url,
        "https://sharepoint.example.test/sites/team/notes.txt"
    );
    for timestamp in [700_000, 1_400_000] {
        assert!(
            verifier
                .verify(
                    "teams",
                    &headers,
                    Zeroizing::new(body.to_vec()),
                    Timestamp::from_millis(timestamp),
                    &Mac,
                    &pool
                )
                .await
                .is_ok()
        );
    }
    for timestamp in [400_000, 1_599_000] {
        assert!(
            verifier
                .verify(
                    "teams",
                    &headers,
                    Zeroizing::new(body.to_vec()),
                    Timestamp::from_millis(timestamp),
                    &Mac,
                    &pool
                )
                .await
                .is_err()
        );
    }
    assert!(
        verifier
            .verify(
                "teams",
                &headers,
                Zeroizing::new(body.to_vec()),
                Timestamp::from_millis(1_000_000),
                &Mac,
                &pool
            )
            .await
            .is_ok()
    );
    assert!(
        verifier
            .verify(
                "teams",
                &headers,
                Zeroizing::new(body.to_vec()),
                Timestamp::from_millis(1_600_000),
                &Mac,
                &pool
            )
            .await
            .is_err()
    );
}
#[tokio::test]
async fn disabled_verifier_fails_closed() {
    assert_eq!(
        Verifier::Unavailable
            .verify(
                "absent",
                &http::HeaderMap::new(),
                Zeroizing::new(vec![]),
                Timestamp::from_millis(0),
                &Mac,
                &pool()
            )
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::CapabilityAbsent
    );
}

#[cfg(feature = "slack")]
proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(32))]
    #[test]
    fn authenticated_slack_json_and_form_parsers_are_total(body in proptest::collection::vec(proptest::num::u8::ANY,0..4096)){
        let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();let pool=pool();let mut headers=http::HeaderMap::new();headers.insert("x-slack-request-timestamp","1000".parse().unwrap());let bytes=[b"v0:1000:".as_slice(),&body].concat();headers.insert("x-slack-signature",format!("v0={}",data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&[9;32],&bytes))).parse().unwrap());
        runtime.block_on(async{if let Ok(event)=(Verifier::Slack{signing_secret:SecretHandleId::from_bytes([1;16])}).verify("slack/team",&headers,Zeroizing::new(body),Timestamp::from_millis(1_000_000),&Mac,&pool).await{let _=event.message();}});
    }
}
#[cfg(feature = "teams")]
proptest::proptest! {
    #[test]
    fn published_jwks_parser_is_total(body in proptest::collection::vec(proptest::num::u8::ANY,0..4096)){
        let _=TeamsKeys::from_published_keys("issuer".into(),"audience".into(),&body);
    }
}

#[cfg(feature = "sms")]
#[tokio::test]
async fn telnyx_provider_signature_produces_bridged_sms_data() {
    use ed25519_dalek::Signer;
    use rtk_webhooks::{
        ingest::{IngestConfig, IngestRegistration, Placement, VerifiedProfile},
        signing::{Ed25519VerifyingKey, TrustedKey},
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
    let registration = IngestRegistration::new(
        IngestConfig {
            id: rtk_types::RegistrationId::from_bytes([1; 16]),
            registrant: rtk_types::PrincipalId::from_bytes([2; 16]),
            device: rtk_types::DeviceId::from_bytes([3; 16]),
            space: rtk_types::SpaceId::from_bytes([4; 16]),
            capability: rtk_proto::CapabilityRef(vec![]),
            origin: "https://member.example.test".into(),
        },
        VerifiedProfile::telnyx("telnyx/profile".into()).unwrap(),
        Placement::Member {
            member_controlled_domain: true,
            tls_passthrough: true,
            host_holds_secret: false,
        },
        false,
        Ok(()),
        rtk_types::DurationMs::from_days(30),
        vec![TrustedKey::Ed25519(
            Ed25519VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap(),
        )],
    )
    .unwrap();
    let verifier = Verifier::Telnyx {
        registration: Box::new(registration),
    };
    let body=br#"{"data":{"id":"event","event_type":"message.received","occurred_at":"1970-01-01T00:16:40Z","payload":{"direction":"inbound","id":"sms","messaging_profile_id":"profile","from":{"phone_number":"+12025550100"},"text":"hello"}}}"#;
    let signed = [b"1000|".as_slice(), body].concat();
    let mut headers = http::HeaderMap::new();
    headers.insert("telnyx-timestamp", "1000".parse().unwrap());
    headers.insert(
        "telnyx-signature-ed25519",
        data_encoding::BASE64
            .encode(&key.sign(&signed).to_bytes())
            .parse()
            .unwrap(),
    );
    let pool = pool();
    let event = verifier
        .verify(
            "telnyx/profile",
            &headers,
            Zeroizing::new(body.to_vec()),
            Timestamp::from_millis(1_000_000),
            &Mac,
            &pool,
        )
        .await
        .unwrap();
    let message = event.message().unwrap();
    assert_eq!(message.text, "hello");
    assert!(matches!(message.trust, Trust::BridgeAsserted));
}

#[cfg(feature = "voice")]
#[tokio::test]
async fn voice_accepts_only_incoming_call_initiation_events() {
    use ed25519_dalek::Signer;
    use rtk_webhooks::{
        ingest::{IngestConfig, IngestRegistration, Placement, VerifiedProfile},
        signing::{Ed25519VerifyingKey, TrustedKey},
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&[6; 32]);
    let registration = IngestRegistration::new(
        IngestConfig {
            id: rtk_types::RegistrationId::from_bytes([6; 16]),
            registrant: rtk_types::PrincipalId::from_bytes([7; 16]),
            device: rtk_types::DeviceId::from_bytes([8; 16]),
            space: rtk_types::SpaceId::from_bytes([9; 16]),
            capability: rtk_proto::CapabilityRef(vec![6; 32]),
            origin: "https://member.example.test".into(),
        },
        VerifiedProfile::telnyx("telnyx/voice".into()).unwrap(),
        Placement::Host,
        false,
        Ok(()),
        rtk_types::DurationMs::from_days(30),
        vec![TrustedKey::Ed25519(
            Ed25519VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap(),
        )],
    )
    .unwrap();
    let body = serde_json::to_vec(&serde_json::json!({
        "data": {
            "id": "call-event",
            "event_type": "call.initiated",
            "occurred_at": "1970-01-01T00:16:40Z",
            "payload": {
                "call_control_id": "call-1",
                "from": "+12025550100",
                "to": "+12025550101",
                "direction": "incoming"
            }
        }
    }))
    .unwrap();
    let verify = |body: &[u8]| {
        let mut signed = b"1000|".to_vec();
        signed.extend_from_slice(body);
        let mut headers = http::HeaderMap::new();
        headers.insert("telnyx-timestamp", "1000".parse().unwrap());
        headers.insert(
            "telnyx-signature-ed25519",
            data_encoding::BASE64
                .encode(&key.sign(&signed).to_bytes())
                .parse()
                .unwrap(),
        );
        (headers, signed)
    };
    let (headers, _) = verify(&body);
    let call = rtk_bridges::voice::VerifiedCall::verify(
        &registration,
        &headers,
        Zeroizing::new(body.clone()),
        Timestamp::from_millis(1_000_000),
        &Mac,
        &pool(),
    )
    .await
    .unwrap();
    assert_eq!(call.call().call_id, "call-1");
    for (event_type, direction) in [
        ("call.answered", "incoming"),
        ("call.initiated", "outgoing"),
    ] {
        let mut rejected = serde_json::from_slice::<serde_json::Value>(&body).unwrap();
        rejected["data"]["event_type"] = event_type.into();
        rejected["data"]["payload"]["direction"] = direction.into();
        let rejected = serde_json::to_vec(&rejected).unwrap();
        let (headers, _) = verify(&rejected);
        assert_eq!(
            rtk_bridges::voice::VerifiedCall::verify(
                &registration,
                &headers,
                Zeroizing::new(rejected),
                Timestamp::from_millis(1_000_000),
                &Mac,
                &pool(),
            )
            .await
            .err()
            .unwrap()
            .outcome(),
            Outcome::PolicyDenied
        );
    }
}

#[cfg(feature = "slack")]
#[tokio::test]
async fn slack_buttons_are_authenticated_proposed_data_not_approval_authority() {
    let payload = serde_json::json!({"type":"block_actions","team":{"id":"T"},"user":{"id":"U"},"channel":{"id":"C"},"actions":[{"action_id":"approve","value":"request-17"}]});
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("payload", &payload.to_string())
        .finish()
        .into_bytes();
    let signed = [b"v0:1000:".as_slice(), body.as_slice()].concat();
    let mut headers = http::HeaderMap::new();
    headers.insert("x-slack-request-timestamp", "1000".parse().unwrap());
    headers.insert(
        "x-slack-signature",
        format!(
            "v0={}",
            data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&[9; 32], &signed))
        )
        .parse()
        .unwrap(),
    );
    let event = Verifier::Slack {
        signing_secret: SecretHandleId::from_bytes([1; 16]),
    }
    .verify(
        "slack/T",
        &headers,
        Zeroizing::new(body.clone()),
        Timestamp::from_millis(1_000_000),
        &Mac,
        &pool(),
    )
    .await
    .unwrap();
    assert_eq!(
        event.event_id(),
        data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&body))
    );
    let message = event.message().unwrap();
    let op = message.operation.unwrap();
    assert_eq!(op.name, "slack.action");
    assert_eq!(op.args["action_id"], "approve");
}
#[cfg(feature = "github")]
#[test]
fn github_markdown_files_are_managed_attachments_but_prose_links_are_not_fetched() {
    let files=github_files("[plan.txt](https://github.com/user-attachments/files/17/plan.txt) ![image](https://github.com/user-attachments/assets/asset-id) [docs](https://example.test/docs) [trick](https://attacker.test/user-attachments/files/1/private)").unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].name, "plan.txt");
    assert!(
        github_files("[x](https://127.0.0.1/private)")
            .unwrap()
            .is_empty()
    );
}
#[cfg(feature = "github")]
proptest::proptest! {
    #[test]
    fn github_attachment_parser_is_total(text in ".{0,8192}") {let _=github_files(&text);}
}

#[cfg(feature = "sms")]
#[tokio::test]
async fn telnyx_only_accepts_inbound_message_events() {
    use ed25519_dalek::Signer;
    use rtk_webhooks::{
        ingest::{IngestConfig, IngestRegistration, Placement, VerifiedProfile},
        signing::{Ed25519VerifyingKey, TrustedKey},
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let registration = IngestRegistration::new(
        IngestConfig {
            id: rtk_types::RegistrationId::from_bytes([1; 16]),
            registrant: rtk_types::PrincipalId::from_bytes([2; 16]),
            device: rtk_types::DeviceId::from_bytes([3; 16]),
            space: rtk_types::SpaceId::from_bytes([4; 16]),
            capability: rtk_proto::CapabilityRef(vec![5; 32]),
            origin: "https://member.example.test".into(),
        },
        VerifiedProfile::telnyx("telnyx/account".into()).unwrap(),
        Placement::Host,
        false,
        Ok(()),
        rtk_types::DurationMs::from_days(30),
        vec![TrustedKey::Ed25519(
            Ed25519VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap(),
        )],
    )
    .unwrap();
    let verifier = Verifier::Telnyx {
        registration: Box::new(registration),
    };
    for (event_type, direction, accepted) in [
        ("message.received", "inbound", true),
        ("message.finalized", "outbound", false),
        ("message.received", "outbound", false),
        ("message.sent", "inbound", false),
    ] {
        let body = serde_json::to_vec(&serde_json::json!({"data":{"id":"event","occurred_at":"2021-02-25T15:02:10Z","event_type":event_type,"payload":{"id":"message","direction":direction}}})).unwrap();
        let mut signed = b"1614265330|".to_vec();
        signed.extend_from_slice(&body);
        let mut headers = http::HeaderMap::new();
        headers.insert("telnyx-timestamp", "1614265330".parse().unwrap());
        headers.insert(
            "telnyx-signature-ed25519",
            data_encoding::BASE64
                .encode(&key.sign(&signed).to_bytes())
                .parse()
                .unwrap(),
        );
        let result = verifier
            .verify(
                "telnyx/account",
                &headers,
                Zeroizing::new(body),
                Timestamp::from_millis(1_614_265_330_000),
                &Mac,
                &pool(),
            )
            .await;
        if accepted {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.err().unwrap().outcome(), Outcome::PolicyDenied);
        }
    }
}

#[cfg(feature = "teams")]
#[tokio::test]
async fn teams_refreshes_pinned_connector_keys_and_retires_old_endorsements() {
    use rsa::{
        signature::{SignatureEncoding, Signer},
        traits::PublicKeyParts,
    };
    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let ca = rtk_testkit::TestCa::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let network = rtk_net::Network::https(
        std::slice::from_ref(&origin),
        &[ca.cert_der().to_vec()],
        &[(origin.clone(), vec!["127.0.0.1".parse().unwrap()])],
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    let connector = rtk_net::Origin::parse(&origin).unwrap();
    let b64 = |v: &[u8]| data_encoding::BASE64URL_NOPAD.encode(v);
    let mut rng = SeededRng::from_u64(82);
    let mut generate = |kid: &str| {
        let key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let published = json!({"keys":[{"kid":kid, "kty":"RSA", "n":b64(&key.n().to_bytes_be()),
            "e":b64(&key.e().to_bytes_be()), "endorsements":["msteams"]}]});
        (
            rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(key),
            published,
        )
    };
    let (first, old) = generate("previous");
    let (second, new) = generate("current");
    let metadata = |url: String| {
        json!({
        "issuer":"https://api.botframework.com","jwks_uri":url,
        "id_token_signing_alg_values_supported":["RS256"]})
    };
    let doc = metadata(format!("{origin}/published"));
    let wrong = metadata("https://elsewhere.example.test/keys".to_owned());
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(ca.issue_localhost().server_config()));
    let mut bad_issuer = doc.clone();
    bad_issuer["issuer"] = json!("https://elsewhere.example.test/");
    let mut bad_algorithm = doc.clone();
    bad_algorithm["id_token_signing_alg_values_supported"] = json!(["RS512"]);
    let (started, refreshing) = tokio::sync::oneshot::channel();
    let (continue_fetch, resume) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let discovery = "/v1/.well-known/openidconfiguration";
        let mut pause = Some((started, resume));
        for (index, (path, response)) in [
            (discovery, doc.clone()),
            ("/published", old),
            (discovery, doc.clone()),
            ("/published", new.clone()),
            (discovery, doc.clone()),
            ("/published", new.clone()),
            (discovery, json!(null)),
            (discovery, doc.clone()),
            ("/published", new.clone()),
            (discovery, doc),
            ("/published", new),
            (discovery, wrong),
            (discovery, bad_issuer),
            (discovery, bad_algorithm),
        ]
        .into_iter()
        .enumerate()
        {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut io = tokio::io::BufReader::new(tls.accept(tcp).await.unwrap());
            let mut line = String::new();
            io.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("GET {path} HTTP/1.1\r\n"));
            loop {
                line.clear();
                assert!(io.read_line(&mut line).await.unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                assert!(!line.to_lowercase().starts_with("authorization:"));
            }
            if index == 2 {
                let (started, resume) = pause.take().unwrap();
                started.send(()).unwrap();
                resume.await.unwrap();
            }
            let status = if response.is_null() {
                "503 Unavailable"
            } else {
                "200 OK"
            };
            let body = response.to_string();
            io.write_all(
                format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            io.shutdown().await.unwrap();
        }
    });
    let pool = pool();
    let at = |seconds| Timestamp::from_millis(seconds * 1000_u64);
    let verifier = Verifier::Teams(
        TeamsKeys::discover("app".into(), network, connector, at(1000), &pool)
            .await
            .unwrap(),
    );
    let message = |kid: &str, key: &rsa::pkcs1v15::SigningKey<rsa::sha2::Sha256>| {
        let header = json!({"alg":"RS256","kid":kid,"jku":"https://elsewhere.example.test/keys"});
        let claims = json!({"iss":"https://api.botframework.com","aud":"app",
            "serviceurl":"https://teams.example.test/","exp":500000});
        let text = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "authorization",
            format!(
                "Bearer {text}.{}",
                b64(&key.sign(text.as_bytes()).to_bytes())
            )
            .parse()
            .unwrap(),
        );
        headers
    };
    let previous = message("previous", &first);
    let current = message("current", &second);
    let verify = async |headers: &http::HeaderMap, now| {
        let body=br#"{"id":"activity","type":"message","channelId":"msteams","serviceUrl":"https://teams.example.test/","from":{"id":"a"},"channelData":{"tenant":{"id":"tenant"}},"conversation":{"id":"channel"},"text":"rotated"}"#;
        verifier
            .verify(
                "teams",
                headers,
                Zeroizing::new(body.to_vec()),
                at(now),
                &Mac,
                &pool,
            )
            .await
            .map(|v| {
                let msg = v.message().unwrap();
                assert_eq!(msg.account.workspace, "tenant");
                assert_eq!(msg.account.user, "a");
                assert_eq!(msg.channel, "channel");
                assert_eq!(msg.text, "rotated");
                v.platform()
            })
    };
    assert_eq!(
        verify(&previous, 1000).await.unwrap(),
        rtk_bridges::Platform::Teams
    );
    assert_eq!(
        verify(&current, 1001).await.unwrap_err().outcome(),
        Outcome::SignatureInvalid
    );
    let cached = async {
        refreshing.await.unwrap();
        assert!(verify(&previous, 1061).await.is_ok());
        continue_fetch.send(()).unwrap();
    };
    let (first, second, ()) = tokio::join!(verify(&current, 1061), verify(&current, 1061), cached);
    assert_eq!(first.unwrap(), rtk_bridges::Platform::Teams);
    assert_eq!(second.unwrap(), rtk_bridges::Platform::Teams);
    assert_eq!(
        verify(&previous, 1061).await.unwrap_err().outcome(),
        Outcome::SignatureInvalid
    );
    let daily = 1061 + 86400;
    verify(&current, daily).await.unwrap();
    for t in [daily + 60, daily + 61] {
        assert_eq!(
            verify(&previous, t).await.unwrap_err().outcome(),
            Outcome::TargetUnavailable
        );
        verify(&current, t).await.unwrap();
    }
    assert_eq!(
        verify(&previous, daily + 120).await.unwrap_err().outcome(),
        Outcome::SignatureInvalid
    );
    // Clock rollback must refresh instead of blocking until the previous wall time.
    verify(&current, 1000).await.unwrap();
    let stale = 1000 + 86400;
    for (t, expected) in [
        (stale, Outcome::TargetMismatch),
        (stale + 1, Outcome::TargetUnavailable),
        (stale + 60, Outcome::SignatureInvalid),
        (stale + 120, Outcome::SignatureInvalid),
    ] {
        assert_eq!(verify(&current, t).await.unwrap_err().outcome(), expected);
    }
    server.await.unwrap();
}

#[cfg(feature = "teams")]
#[tokio::test]
#[ignore = "live Microsoft public metadata and signing keys"]
async fn fetches_public_bot_framework_connector_keys() {
    use rtk_env::Clock;
    let network = rtk_net::Network::https(
        &["https://login.botframework.com".into()],
        &[],
        &[],
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    Verifier::microsoft_teams(
        "discovery-only".into(),
        network,
        rtk_env::SystemClock.now(),
        &pool(),
    )
    .await
    .unwrap();
}
