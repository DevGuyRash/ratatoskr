//! PRD §5, §13.3 and §25 A4: the shipped OHTTP route enforces anonymous read
//! boundaries and bounds unauthenticated decapsulation before the shared compute pool.
mod common;
use common::*;
#[cfg(any(not(feature = "acme"), not(feature = "ohttp")))]
use rtk_types::{HasOutcome, Outcome};

#[tokio::test]
async fn proxy_tls_and_direct_device_code_enrollment_cannot_share_a_listener() {
    use rtk_broker::{BrokerResult, DeviceCodeReply, DeviceCodeService, Listing, Pending};

    struct Unused;
    impl DeviceCodeService for Unused {
        fn active(
            &self,
            _: rtk_types::PrincipalId,
            _: rtk_types::DeviceId,
        ) -> Pending<'_, BrokerResult<bool>> {
            panic!("a rejected listener must never check a session")
        }
        fn listing(
            &self,
            _: rtk_types::PrincipalId,
            _: rtk_types::DeviceId,
        ) -> Pending<'_, BrokerResult<Option<Listing>>> {
            panic!("a rejected listener must never list a device")
        }
        fn exchange(
            &self,
            _: std::net::IpAddr,
            _: bytes::Bytes,
        ) -> Pending<'_, BrokerResult<DeviceCodeReply>> {
            panic!("a rejected listener must never forward a request")
        }
        fn follow(
            &self,
            _: rtk_types::PrincipalId,
            _: rtk_broker::JournalPage,
        ) -> Pending<'_, BrokerResult<Option<rtk_broker::Followed>>> {
            panic!("a rejected listener has no journal to read")
        }
        fn revoked(&self, _: u64) -> Pending<'_, BrokerResult<(u64, Vec<rtk_types::PrincipalId>)>> {
            panic!("a rejected listener must never put anybody out")
        }
    }

    let env = Env::new(Backend::Sqlite).await.unwrap();
    let state = env.path("proxy");
    let path = write_config(&env, &state, "");
    let mut config = rtk_broker::BrokerConfig::load(&path).unwrap();
    config.server.proxy_ca = Some("ca.pem".into());
    assert!(matches!(
        rtk_broker::launch_with_enrollment(&config, false, Some(std::sync::Arc::new(Unused))).await,
        Err(rtk_broker::BrokerError::Config(_))
    ));
    rtk_broker::launch(&config, false)
        .await
        .unwrap()
        .shutdown()
        .await;
}

#[cfg(feature = "ohttp")]
fn missing_handle() -> Vec<u8> {
    rtk_codec::to_vec(&rtk_kt::LookupIdentifier::Handle(
        "missing@example.test".into(),
    ))
    .unwrap()
}

#[cfg(feature = "ohttp")]
async fn relayed_lookup(https: &Https, config: &[u8]) -> (u16, Vec<u8>) {
    relayed_read(https, config, "POST", "/v1/kt/lookup").await
}

#[cfg(feature = "ohttp")]
async fn relayed_read(https: &Https, config: &[u8], method: &str, path: &str) -> (u16, Vec<u8>) {
    let (encrypted, context) = encapsulate(config, method, path, false, false);
    let response = https
        .request(
            "POST",
            "/v1/ohttp",
            encrypted,
            &[("content-type", "message/ohttp-req".into())],
        )
        .await;
    assert_eq!(response.status, 200);
    let plain = context.decapsulate(&response.body).unwrap();
    let inner = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(plain)).unwrap();
    (
        inner.control().status().unwrap().into(),
        inner.content().to_vec(),
    )
}

#[cfg(feature = "ohttp")]
fn encapsulate(
    config: &[u8],
    method: &str,
    path: &str,
    header: bool,
    body: bool,
) -> (Vec<u8>, ohttp::ClientResponse) {
    let mut message = bhttp::Message::request(
        method.as_bytes().to_vec(),
        b"https".to_vec(),
        b"sink.test".to_vec(),
        path.as_bytes().to_vec(),
    );
    if header {
        message.put_header(b"x-client".to_vec(), b"identity".to_vec());
    }
    if path == "/v1/kt/lookup" {
        message.write_content(missing_handle());
    } else if body {
        message.write_content(b"body");
    }
    let mut plain = Vec::new();
    message
        .write_bhttp(bhttp::Mode::KnownLength, &mut plain)
        .unwrap();
    ohttp::ClientRequest::from_encoded_config(config)
        .unwrap()
        .encapsulate(&plain)
        .unwrap()
}

#[cfg(feature = "ohttp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_route_refuses_hostile_reads_and_limits_relay_work_without_a_single_client_bucket()
{
    use rtk_net::oblivious::{Gateway, GatewaySeed, UtcDay};
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let state = env.path("public-network");
    let path = write_config(&env, &state, "");
    let mut config = rtk_broker::BrokerConfig::load(&path).unwrap();
    let keys = rtk_broker::BrokerKeys::load_or_create(&state, "rtk.broker.kt").unwrap();
    let today = now();
    let seed = [31; 32];
    private_file(&state.join("gateway.seed"), &seed);
    let gateway = Gateway::new(
        UtcDay::at(today),
        rtk_net::Origin::parse("https://sink.test").unwrap(),
        GatewaySeed::from_storage(zeroize::Zeroizing::new(seed)),
    )
    .unwrap();
    config.operator.roles.push(rtk_kt::OperatorRole::Gateway);
    config.operator.gateway_configs = vec![rtk_kt::GatewayKeyConfig {
        broker: *keys.broker_id().as_bytes(),
        utc_day: today.as_millis() / 86_400_000,
        gateway: "https://sink.test/v1/ohttp".into(),
        key_config_digest: rtk_crypto::sha256(gateway.configuration()),
        revoked: false,
    }];
    config.oblivious_gateway = Some(rtk_broker::config::ObliviousGatewayConfig {
        relay_lookups: Default::default(),
        broker_origin: "https://sink.test".into(),
        seeds: vec![rtk_broker::config::DailyGatewaySeed {
            utc_day: today.as_millis() / 86_400_000,
            seed_file: "gateway.seed".into(),
        }],
    });
    for length in [31, 33] {
        private_file(&state.join("gateway.seed"), &vec![31; length]);
        let result = rtk_broker::launch(&config, false).await;
        assert!(
            matches!(result, Err(rtk_broker::BrokerError::Config(ref error)) if error.contains("32-byte gateway seed"))
        );
    }
    private_file(&state.join("gateway.seed"), &seed);
    let valid_digest = config.operator.gateway_configs[0].key_config_digest;
    config.operator.gateway_configs[0].key_config_digest = [0; 32];
    let error = match rtk_broker::launch(&config, false).await {
        Ok(broker) => {
            broker.shutdown().await;
            panic!("mismatched seed accepted")
        }
        Err(error) => error,
    };
    assert!(error.to_string().contains("seed must match"), "{error}");
    config.operator.gateway_configs[0].key_config_digest = valid_digest;
    // The declared egress uses its mapped spelling, the listener sees IPv4.
    config
        .oblivious_gateway
        .as_mut()
        .unwrap()
        .relay_lookups
        .insert(
            std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
            rtk_broker::config::Rate {
                count: 2,
                per_ms: 60_000,
            },
        );
    config.rate.link_fetches.count = 0;
    config.rate.oblivious_requests.count = 1;
    config.rate.directory_searches.count = 1;
    config.rate.lookups.count = 0;
    let broker = rtk_broker::launch(&config, false).await.unwrap();
    let https = Https::new(broker.local_addr, &env.ca);
    assert_eq!(
        https
            .request("GET", "/v1/directory", Vec::new(), &[])
            .await
            .status,
        200
    );
    assert_eq!(
        https
            .request("GET", "/v1/directory", Vec::new(), &[])
            .await
            .status,
        429
    );
    for path in [
        "/v1/kt/checkpoint",
        "/v1/kt/consistency?size=0&root=0000000000000000000000000000000000000000000000000000000000000000",
    ] {
        assert_eq!(
            https.request("GET", path, Vec::new(), &[]).await.status,
            429
        );
    }
    let baseline = https.request("GET", "/missing", Vec::new(), &[]).await;
    let mut requests = 0;
    for (method, path, header, body) in [
        ("GET", "/r", true, false),
        ("GET", "/v1/ws", false, false),
        ("GET", "/v1/feeds/x", false, false),
        ("POST", "/r", false, false),
        ("GET", "/r", false, true),
    ] {
        let (encrypted, _) = encapsulate(gateway.configuration(), method, path, header, body);
        let response = https
            .request(
                "POST",
                "/v1/ohttp",
                encrypted,
                &[("content-type", "message/ohttp-req".into())],
            )
            .await;
        requests += 1;
        assert_eq!(response.status, 404);
        assert_eq!(response.body, baseline.body);
    }
    let (encrypted, context) = encapsulate(
        gateway.configuration(),
        "POST",
        "/v1/kt/lookup",
        false,
        false,
    );
    let response = https
        .request(
            "POST",
            "/v1/ohttp",
            encrypted,
            &[("content-type", "message/ohttp-req".into())],
        )
        .await;
    requests += 1;
    assert_eq!(response.status, 200);
    let plain = context.decapsulate(&response.body).unwrap();
    let inner = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(plain)).unwrap();
    assert_eq!(
        inner.control().status().map(u16::from),
        Some(429),
        "a disabled public read stays disabled through the relay"
    );
    while requests < 50 {
        let (encrypted, context) = encapsulate(
            gateway.configuration(),
            "GET",
            "/v1/directory",
            false,
            false,
        );
        let response = https
            .request(
                "POST",
                "/v1/ohttp",
                encrypted,
                &[("content-type", "message/ohttp-req".into())],
            )
            .await;
        requests += 1;
        assert_eq!(response.status, 200);
        let plain = context.decapsulate(&response.body).unwrap();
        let inner = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(plain)).unwrap();
        assert_eq!(
            inner.control().status().map(u16::from),
            Some(200),
            "disabling links must not disable relayed directory reads"
        );
    }
    // Invalid ciphertext is rejected before any decapsulation is queued once the address is spent.
    assert_eq!(
        https
            .request(
                "POST",
                "/v1/ohttp",
                vec![0],
                &[("content-type", "message/ohttp-req".into())]
            )
            .await
            .status,
        429
    );
    broker.shutdown().await;

    // Each miss spends one slot. Two declared egresses and direct traffic stay independent.
    config.rate.lookups.count = 1;
    let gateway_config = config.oblivious_gateway.as_mut().unwrap();
    gateway_config.relay_lookups.insert(
        [127, 0, 0, 2].into(),
        rtk_broker::config::Rate {
            count: 2,
            per_ms: 60_000,
        },
    );
    let broker = rtk_broker::launch(&config, false).await.unwrap();
    let first = Https::new(broker.local_addr, &env.ca);
    let mut second = Https::new(broker.local_addr, &env.ca);
    second.local_address = Some([127, 0, 0, 2].into());
    let mut ordinary = Https::new(broker.local_addr, &env.ca);
    ordinary.local_address = Some([127, 0, 0, 3].into());
    let keys = gateway.configuration();
    for _ in 0..2 {
        assert_eq!(relayed_lookup(&first, keys).await.0, 404);
    }
    assert_eq!(
        relayed_lookup(&first, keys).await,
        (429, b"kt-lookup-relay-limit".to_vec())
    );
    assert_eq!(relayed_lookup(&second, keys).await.0, 404);
    assert_eq!(
        first
            .request("POST", "/v1/kt/lookup", missing_handle(), &[])
            .await
            .status,
        404
    );
    assert_eq!(relayed_lookup(&ordinary, keys).await.0, 404);
    assert_eq!(
        ordinary
            .request(
                "POST",
                "/v1/ohttp",
                vec![0],
                &[("content-type", "message/ohttp-req".into())]
            )
            .await
            .status,
        429
    );
    let refusal = ordinary
        .request("POST", "/v1/kt/lookup", missing_handle(), &[])
        .await;
    assert_eq!(refusal.status, 429);
    assert_eq!(refusal.body.as_slice(), b"kt-lookup-address-limit");
    broker.shutdown().await;

    // Leave envelope headroom so an inner 429 can only come from that read's limit.
    config.rate.oblivious_requests.count = 6;
    config.rate.link_fetches.count = 1;
    config.rate.feeds.count = 1;
    let broker = rtk_broker::launch(&config, false).await.unwrap();
    let mut ordinary = Https::new(broker.local_addr, &env.ca);
    ordinary.local_address = Some([127, 0, 0, 3].into());
    for (path, first) in [
        ("/v1/directory", 200),
        #[cfg(feature = "gateway-links")]
        ("/l/missing", 404),
    ] {
        for expected in [first, 429] {
            assert_eq!(
                relayed_read(&ordinary, keys, "GET", path).await.0,
                expected,
                "{path}"
            );
        }
    }
    // Feeds are outside the gateway allowlist, even with a well-formed space ID.
    let feed = "/v1/feeds/00000000000000000000000000000001.json";
    for direct in [404, 429] {
        let (encrypted, _) = encapsulate(keys, "GET", feed, false, false);
        assert_eq!(
            ordinary
                .request(
                    "POST",
                    "/v1/ohttp",
                    encrypted,
                    &[("content-type", "message/ohttp-req".into())],
                )
                .await
                .status,
            404
        );
        assert_eq!(
            ordinary.request("GET", feed, vec![], &[]).await.status,
            direct
        );
    }
    broker.shutdown().await;

    // An IPv4 client on a dual-stack listener arrives as an IPv4-mapped IPv6 peer.
    #[cfg(target_os = "linux")]
    {
        config.server.listen = "[::ffff:127.0.0.1]:0".parse().unwrap();
        let broker = rtk_broker::launch(&config, false).await.unwrap();
        let client = Https::new(([127, 0, 0, 1], broker.local_addr.port()).into(), &env.ca);
        for _ in 0..2 {
            assert_eq!(relayed_lookup(&client, keys).await.0, 404);
        }
        broker.shutdown().await;
    }
}

#[tokio::test]
async fn unbuilt_network_capabilities_are_typed_refusals_and_gateway_role_is_required() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let state = env.path("network-config");
    let path = write_config(&env, &state, "");
    let text = std::fs::read_to_string(path).unwrap();
    let gateway_text =
        format!("{text}\n[oblivious_gateway]\nbroker_origin = \"https://sink.test\"\nseeds = []\n");
    assert!(
        rtk_broker::BrokerConfig::parse(&gateway_text).is_err(),
        "OHTTP role is required"
    );
    #[cfg(not(feature = "acme"))]
    {
        let config = rtk_broker::BrokerConfig::parse(&format!(
            "{text}\n[acme]\ndirectory = \"https://ca.test/directory\"\n"
        ))
        .unwrap();
        assert_eq!(
            rtk_broker::launch(&config, false)
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::CapabilityAbsent
        );
    }
    #[cfg(not(feature = "ohttp"))]
    {
        let mut config = rtk_broker::BrokerConfig::load(&write_config(&env, &state, "")).unwrap();
        config.oblivious_gateway = Some(rtk_broker::config::ObliviousGatewayConfig {
            relay_lookups: Default::default(),
            broker_origin: "https://sink.test".into(),
            seeds: Vec::new(),
        });
        config.operator.roles.push(rtk_kt::OperatorRole::Gateway);
        assert_eq!(
            rtk_broker::launch(&config, false)
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::CapabilityAbsent
        );
    }
}

#[tokio::test]
async fn broker_rejects_insecure_private_files_before_serving() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let state = env.path("private-broker");
    let config = rtk_broker::BrokerConfig::load(&write_config(&env, &state, "")).unwrap();
    let path = state.join("key.pem");
    extra_reader(&path, true);
    assert!(matches!(rtk_broker::launch(&config,false).await,
        Err(rtk_broker::BrokerError::Config(ref e)) if e.contains("TLS certificate or key")));
    extra_reader(&path, false);
    let seed = state.join("broker.seed");
    rtk_broker::BrokerKeys::load_or_create(&state, "rtk.broker.kt").unwrap();
    extra_reader(&seed, true);
    let refused = || {
        matches!(rtk_broker::BrokerKeys::load_or_create(&state, "rtk.broker.kt"),
        Err(rtk_broker::BrokerError::Config(ref e)) if e.contains("cannot open broker seed"))
    };
    assert!(refused());
    extra_reader(&seed, false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        std::fs::rename(&seed, state.join("original")).unwrap();
        symlink("original", &seed).unwrap();
        assert!(refused());
        std::fs::remove_file(&seed).unwrap();
        std::fs::rename(state.join("original"), &seed).unwrap();
        std::fs::rename(state.join("cert.pem"), state.join("public.pem")).unwrap();
        symlink("public.pem", state.join("cert.pem")).unwrap();
    }
    rtk_broker::launch(&config, false)
        .await
        .unwrap()
        .shutdown()
        .await;
}
