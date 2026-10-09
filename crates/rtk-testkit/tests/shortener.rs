mod common;
use rtk_testkit::{TestCa, shortener::ShortenerFake};
use rtk_types::Timestamp;

fn create(slug: &str, visits: u32) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"longUrl":"https://broker.invalid/l/handle", "customSlug":slug, "validUntil":"2030-01-01T00:00:00Z", "maxVisits":visits,"tags":["ratatoskr"]})).unwrap()
}

#[tokio::test]
async fn shlink_create_lookup_isolation_visits_expiry_delete_and_wrong_origin() {
    let ca = TestCa::new();
    let fake = ShortenerFake::start(&ca, Timestamp::from_millis(0)).await;
    let api = format!("{}/rest/v3/short-urls", fake.url());
    let owner = [("x-api-key", "author-one")];
    let other = [("x-api-key", "author-two")];
    assert_eq!(
        common::post(&ca, &api, &[], &create("abc", 2)).await.status,
        401
    );
    let created = common::post(&ca, &api, &owner, &create("abc", 2)).await;
    assert_eq!(created.status, 200);
    let value: serde_json::Value = serde_json::from_slice(&created.body).unwrap();
    let short = value["shortUrl"].as_str().unwrap();
    assert_eq!(short, format!("{}/abc", fake.url()));
    assert_eq!(value["meta"]["maxVisits"], 2);
    assert_eq!(
        common::post(&ca, &api, &owner, &create("abc", 2))
            .await
            .status,
        400
    );
    let item = format!("{api}/abc");
    for (method, url) in [
        ("GET", item.clone()),
        ("GET", format!("{item}/visits")),
        ("PATCH", item.clone()),
        ("DELETE", item.clone()),
    ] {
        assert_eq!(
            common::request(
                &ca,
                method,
                &url,
                &other,
                br#"{"longUrl":"https://attacker.invalid/"}"#
            )
            .await
            .status,
            404
        );
    }
    let list = common::request(&ca, "GET", &format!("{api}?searchTerm=abc"), &other, b"").await;
    let list: serde_json::Value = serde_json::from_slice(&list.body).unwrap();
    assert_eq!(list["shortUrls"]["data"], serde_json::json!([]));
    assert_eq!(
        common::request(&ca, "GET", &item, &owner, b"").await.status,
        200
    );
    let visit = common::get(&ca, short).await;
    assert_eq!(visit.status, 302);
    assert_eq!(visit.headers["location"], "https://broker.invalid/l/handle");
    assert!(fake.redirect_to("abc", "https://wrong-origin.invalid/stolen"));
    assert_eq!(
        common::get(&ca, short).await.headers["location"],
        "https://wrong-origin.invalid/stolen"
    );
    assert_eq!(common::get(&ca, short).await.status, 404);
    assert_eq!(
        common::post(&ca, &api, &owner, &create("expires", 5))
            .await
            .status,
        200
    );
    fake.set_now(Timestamp::from_millis(1_893_456_000_000));
    assert_eq!(
        common::get(&ca, &format!("{}/expires", fake.url()))
            .await
            .status,
        404
    );
    assert_eq!(
        common::request(&ca, "DELETE", &item, &owner, b"")
            .await
            .status,
        204
    );
    assert_eq!(
        common::request(&ca, "GET", &item, &owner, b"").await.status,
        404
    );
}

#[tokio::test]
async fn hostile_redirects_are_distinct_from_author_supplied_urls() {
    let ca = TestCa::new();
    let fake = ShortenerFake::start(&ca, Timestamp::from_millis(0)).await;
    let api = format!("{}/rest/v3/short-urls", fake.url());
    let owner = [("x-api-key", "author-one")];
    assert_eq!(
        common::post(&ca, &api, &owner, &create("hostile", 10))
            .await
            .status,
        200
    );
    for target in [
        "https://wrong.invalid/#replacement",
        "http://wrong.invalid/plaintext",
    ] {
        assert!(fake.redirect_to("hostile", target));
        assert_eq!(
            common::get(&ca, &format!("{}/hostile", fake.url()))
                .await
                .headers["location"],
            target
        );
    }
    assert!(!fake.redirect_to("hostile", "https://wrong.invalid/\r\nx-injected: true"));
    assert!(!fake.redirect_to("missing", "https://wrong.invalid/"));
    for target in [
        "https://user@broker.invalid/l/handle",
        "https://user:password@broker.invalid/l/handle",
        "https://broker.invalid/l/handle#key",
        "http://broker.invalid/l/handle",
    ] {
        let mut request: serde_json::Value =
            serde_json::from_slice(&create("rejected", 1)).unwrap();
        request["longUrl"] = serde_json::json!(target);
        assert_eq!(
            common::post(&ca, &api, &owner, request.to_string().as_bytes())
                .await
                .status,
            400
        );
        assert_eq!(
            common::request(
                &ca,
                "PATCH",
                &format!("{api}/hostile"),
                &owner,
                serde_json::json!({"longUrl":target}).to_string().as_bytes()
            )
            .await
            .status,
            400
        );
    }
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(24))]
    #[test]
    fn shlink_create_parser_never_panics_on_untrusted_json(body in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048)) {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let ca = TestCa::new();
            let fake = ShortenerFake::start(&ca, Timestamp::from_millis(0)).await;
            let response = common::post(&ca, &format!("{}/rest/v3/short-urls", fake.url()), &[("x-api-key", "author")], &body).await;
            assert!([200, 400].contains(&response.status));
            let mut fragment = serde_json::from_slice::<serde_json::Value>(&create("fragment", 1)).unwrap();
            fragment["longUrl"] = serde_json::json!("https://broker.invalid/l/handle#planted-key");
            assert_eq!(common::post(&ca, &format!("{}/rest/v3/short-urls", fake.url()), &[("x-api-key", "author")], fragment.to_string().as_bytes()).await.status, 400);
        });
    }
}
