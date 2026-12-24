use rtk_testkit::s3::{fake_s3, sign_request};

#[tokio::test]
async fn s3_authentication_conditional_writes_and_retention_are_observable_over_tls() {
    let (url, state, task, client) = fake_s3().await;
    let url = format!("{url}/object");
    assert_eq!(
        client
            .put(&url)
            .body("unsigned")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let make = |body: &'static str| {
        sign_request(
            client
                .put(&url)
                .header("if-none-match", "*")
                .header("x-amz-object-lock-mode", "COMPLIANCE")
                .header(
                    "x-amz-object-lock-retain-until-date",
                    "2030-01-01T00:00:00Z",
                )
                // S3 refuses a locked upload without one.
                .header(
                    "x-amz-checksum-sha256",
                    data_encoding::BASE64.encode(&rtk_crypto::sha256(body.as_bytes())),
                )
                .body(body)
                .build()
                .unwrap(),
        )
    };
    let (a, b) = tokio::join!(
        client.execute(make("first")),
        client.execute(make("second"))
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    let mut statuses = [a.status().as_u16(), b.status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [200, 412]);
    let get = client
        .execute(sign_request(client.get(&url).build().unwrap()))
        .await
        .unwrap();
    assert_eq!(get.headers()["x-amz-object-lock-mode"], "COMPLIANCE");
    assert_eq!(
        get.headers()["x-amz-object-lock-retain-until-date"],
        "2030-01-01T00:00:00Z"
    );
    let tag = get.headers()["etag"].clone();
    let winning = get.text().await.unwrap();
    assert_eq!(winning, if a.status() == 200 { "first" } else { "second" });
    let put = |tag| {
        sign_request(
            client
                .put(&url)
                .header("if-match", tag)
                .body("successor")
                .build()
                .unwrap(),
        )
    };
    assert_eq!(
        client.execute(put(tag.clone())).await.unwrap().status(),
        200
    );
    assert_eq!(client.execute(put(tag)).await.unwrap().status(), 412);
    assert_eq!(state.objects.lock().unwrap().len(), 1);
    task.abort();
    let _ = task.await;
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(24))]
    #[test]
    fn s3_http_parser_preserves_arbitrary_binary_bodies(body in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..10000)) {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (url, _, task, client) = fake_s3().await;
            let request = sign_request(client.put(&url).header("if-none-match", "*").body(body.clone()).build().unwrap());
            assert_eq!(client.execute(request).await.unwrap().status(), 200);
            let get = sign_request(client.get(&url).build().unwrap());
            assert_eq!(client.execute(get).await.unwrap().bytes().await.unwrap(), body);
            task.abort();
            let _ = task.await;
        });
    }
}
