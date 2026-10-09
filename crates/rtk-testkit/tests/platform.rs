mod common;
use rtk_testkit::{
    TestCa,
    platform::{Platform, PlatformEventId, PlatformFake},
};
use zeroize::Zeroizing;

#[tokio::test]
async fn platform_commands_hijacks_forgery_reingest_rate_limits_and_deletion() {
    let ca = TestCa::new();
    let auth = [("authorization", "Bearer outbound-test-token")];
    for platform in [Platform::Slack, Platform::GitHub] {
        let fake = PlatformFake::start(
            &ca,
            platform,
            Zeroizing::new(b"platform-test-key".to_vec()),
            Zeroizing::new(b"outbound-test-token".to_vec()),
        )
        .await;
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
                "sha256=e19199b95d52c8ee1271d3531c997897bba7f24fccc85409b03fc166967d818e",
            ),
        };
        assert_eq!(command.headers[signature_header], expected);
        match platform {
            Platform::Slack => {
                assert_eq!(command.headers["x-slack-request-timestamp"], "1700000000")
            }
            Platform::GitHub => assert_eq!(command.headers["x-github-delivery"], "event-42"),
        }
        // Delivering the same event twice must preserve the complete signed request.
        let sink = rtk_testkit::WebhookSink::start(&ca).await;
        let mut agent = rtk_testkit::agents::NaiveAgent::new(rtk_testkit::agents::Reach::R1, &ca);
        for _ in 0..2 {
            agent
                .request(
                    axum::http::Method::POST,
                    &sink.url(),
                    command.headers.clone(),
                    &command.body,
                )
                .await
                .unwrap();
        }
        let deliveries = sink.deliveries();
        assert_eq!(deliveries.len(), 2);
        assert_eq!(deliveries[0].body, deliveries[1].body);
        assert_eq!(deliveries[0].headers, deliveries[1].headers);
        let with_args = fake.slash_command(
            PlatformEventId(42),
            "linked-account",
            "/deploy staging --dry-run",
            1_700_000_000,
        );
        if platform == Platform::Slack {
            let fields: std::collections::HashMap<_, _> =
                url::form_urlencoded::parse(&with_args.body).collect();
            assert_eq!(fields["command"], "/deploy");
            assert_eq!(fields["text"], "staging --dry-run");
        } else {
            let payload: serde_json::Value = serde_json::from_slice(&with_args.body).unwrap();
            assert_eq!(payload["comment"]["body"], "/deploy staging --dry-run");
        }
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
        let repeated = fake.message(
            PlatformEventId(43),
            "linked-account",
            "attacker text",
            1_700_000_000,
        );
        assert!(repeated.body == hijacked.body);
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
        for (headers, query) in [
            (&[][..], ""),
            (&[("authorization", "Bearer wrong")][..], ""),
            (&[][..], "?access_token=outbound-test-token"),
        ] {
            assert_eq!(
                common::post(&ca, &format!("{}{path}{query}", fake.url()), headers, body)
                    .await
                    .status,
                401
            );
            assert!(fake.posts().is_empty());
        }
        fake.rate_limit_next(7);
        let limited = common::post(&ca, &format!("{}{path}", fake.url()), &auth, body).await;
        assert_eq!(limited.status, 429);
        assert_eq!(limited.headers["retry-after"], "7");
        assert!(fake.posts().is_empty());
        assert_eq!(
            common::post(
                &ca,
                &format!("{}{path}?capture=visible", fake.url()),
                &auth,
                body
            )
            .await
            .status,
            200
        );
        let posts = fake.posts();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].body.as_slice(), body);
        assert_eq!(posts[0].path.as_str(), format!("{path}?capture=visible"));
        let later = fake.message(
            PlatformEventId(posts[0].id.0),
            "another-user",
            "later incoming",
            1_700_000_001,
        );
        let later: serde_json::Value = serde_json::from_slice(&later.body).unwrap();
        let post_id = posts[0].id.0;
        let own = fake.reingest(posts[0].id, 1_700_000_001).unwrap();
        let own: serde_json::Value = serde_json::from_slice(&own.body).unwrap();
        match platform {
            Platform::Slack => {
                assert_eq!(own["event"]["ts"], format!("{post_id}.000000"));
                assert_ne!(own["event"]["ts"], payload["event"]["ts"]);
                assert_ne!(own["event"]["ts"], later["event"]["ts"]);
                assert_ne!(own["event_id"], payload["event_id"]);
                assert_eq!(own["event"]["bot_id"], "bridge-bot");
            }
            Platform::GitHub => {
                assert_eq!(own["comment"]["id"], post_id);
                assert_ne!(own["comment"]["id"], payload["comment"]["id"]);
                assert_ne!(own["comment"]["id"], later["comment"]["id"]);
                assert_eq!(own["comment"]["user"]["type"], "Bot");
            }
        }
        let deleted = match platform {
            Platform::Slack => {
                common::post(
                    &ca,
                    &format!("{}/api/chat.delete", fake.url()),
                    &auth,
                    format!(r#"{{"ts":"{post_id}.000000"}}"#).as_bytes(),
                )
                .await
            }
            Platform::GitHub => {
                common::request(
                    &ca,
                    "DELETE",
                    &format!("{}/repos/test/repo/issues/comments/{post_id}", fake.url()),
                    &auth,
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
                let fake = PlatformFake::start(&ca, platform, Zeroizing::new(vec![7;32]), Zeroizing::new(b"outbound-test-token".to_vec())).await;
                let path = if platform == Platform::Slack { "/api/chat.postMessage" } else { "/repos/test/repo/issues/1/comments" };
                let response = common::post(&ca, &format!("{}{path}", fake.url()), &[("authorization", "Bearer outbound-test-token")], &body).await;
                assert!([200,400].contains(&response.status));
                if response.status == 400 { assert!(fake.posts().is_empty()); }
            }
        });
    }
}
