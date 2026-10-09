mod common;
use rtk_testkit::{
    TestCa,
    platform::{Platform, PlatformEventId, PlatformFake},
};
use zeroize::Zeroizing;

#[tokio::test]
async fn platform_commands_hijacks_forgery_reingest_rate_limits_and_deletion() {
    let ca = TestCa::new();
    for platform in [Platform::Slack, Platform::GitHub] {
        let fake =
            PlatformFake::start(&ca, platform, Zeroizing::new(b"platform-test-key".to_vec())).await;
        let command = fake.slash_command(
            PlatformEventId(42),
            "linked-account",
            "/deploy",
            1_700_000_000,
        );
        // Expected MACs independently calculated with Python's hmac/hashlib from each
        // provider's documented signing input, not the fake's signing implementation.
        let (signature_header, expected) = match platform {
            Platform::Slack => (
                "x-slack-signature",
                "v0=193cfd58439aa6a7bfdae0accaaa7de0d63682460e59905e3e77276f792b63f4",
            ),
            Platform::GitHub => (
                "x-hub-signature-256",
                "sha256=25260a84fb068464f02bd34dff9471efd7b69dd17551811ffb2154fa288ae7bd",
            ),
        };
        assert_eq!(command.headers[signature_header], expected);
        let mut hijacked = fake.message(
            PlatformEventId(43),
            "linked-account",
            "attacker text",
            1_700_000_000,
        );
        let payload: serde_json::Value = serde_json::from_slice(&hijacked.body).unwrap();
        let account = match platform {
            Platform::Slack => &payload["event"]["user"],
            Platform::GitHub => &payload["sender"]["login"],
        };
        assert_eq!(account, "linked-account");
        let signature = hijacked.headers[signature_header].clone();
        hijacked.forge(b"forged event");
        assert_eq!(hijacked.headers[signature_header], signature);
        assert_eq!(hijacked.body.as_slice(), b"forged event");
        let (path, body) = match platform {
            Platform::Slack => (
                "/api/chat.postMessage",
                br#"{"channel":"test-channel","text":"bridge post"}"#.as_slice(),
            ),
            Platform::GitHub => (
                "/repos/test/repo/issues/1/comments",
                br#"{"body":"bridge post"}"#.as_slice(),
            ),
        };
        fake.rate_limit_next(7);
        let limited = common::post(&ca, &format!("{}{path}", fake.url()), &[], body).await;
        assert_eq!(limited.status, 429);
        assert_eq!(limited.headers["retry-after"], "7");
        assert!(fake.posts().is_empty());
        assert_eq!(
            common::post(&ca, &format!("{}{path}", fake.url()), &[], body)
                .await
                .status,
            200
        );
        let posts = fake.posts();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].body.as_slice(), body);
        let own = fake.reingest(posts[0].id, 1_700_000_001).unwrap();
        let own: serde_json::Value = serde_json::from_slice(&own.body).unwrap();
        match platform {
            Platform::Slack => {
                assert_eq!(own["event"]["ts"], "1.000000");
                assert_eq!(own["event"]["bot_id"], "bridge-bot");
            }
            Platform::GitHub => {
                assert_eq!(own["comment"]["id"], 1);
                assert_eq!(own["comment"]["user"]["type"], "Bot");
            }
        }
        let deleted = match platform {
            Platform::Slack => {
                common::post(
                    &ca,
                    &format!("{}/api/chat.delete", fake.url()),
                    &[],
                    br#"{"ts":"1.000000"}"#,
                )
                .await
            }
            Platform::GitHub => {
                common::request(
                    &ca,
                    "DELETE",
                    &format!("{}/repos/test/repo/issues/comments/1", fake.url()),
                    &[],
                    b"",
                )
                .await
            }
        };
        assert!([200, 204].contains(&deleted.status));
        assert!(fake.posts()[0].deleted);
        assert!(fake.reingest(posts[0].id, 1_700_000_002).is_none());
    }
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(24))]
    #[test]
    fn platform_body_parsers_fail_cleanly(body in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1024)) {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let ca = TestCa::new();
            for platform in [Platform::Slack, Platform::GitHub] {
                let fake = PlatformFake::start(&ca, platform, Zeroizing::new(vec![7;32])).await;
                let path = if platform == Platform::Slack { "/api/chat.postMessage" } else { "/repos/test/repo/issues/1/comments" };
                let response = common::post(&ca, &format!("{}{path}", fake.url()), &[], &body).await;
                assert!([200,400].contains(&response.status));
                if response.status == 400 { assert!(fake.posts().is_empty()); }
            }
        });
    }
}
