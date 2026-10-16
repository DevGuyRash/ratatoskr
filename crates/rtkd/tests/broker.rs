#![cfg(all(unix, feature = "broker"))]
//! The actual binary's broker entry, private-CA TLS 1.3, and concrete store selection.
use rtk_env::SystemClock;
use rtk_net::{
    Destination, HttpRequest, InternalDestination, Limits, Network, NetworkPolicy, Origin,
    Protocol, SendProgress, SystemDns,
    tls::{ClientTls, TrustRoots},
};
use rtk_testkit::TestCa;
use serde_json::json;
use std::{
    io::Write, net::IpAddr, os::unix::fs::OpenOptionsExt, path::Path, sync::Arc, time::Duration,
};

fn private_file(path: &Path, bytes: &[u8]) {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}
fn network(ca: &TestCa, port: u16) -> Network {
    let mut policy = NetworkPolicy::default();
    policy.allowed_ports.insert((Protocol::Https, port));
    policy.internal_destinations.push(InternalDestination {
        origin: Origin::parse(&format!("https://127.0.0.1:{port}")).unwrap(),
        addresses: [IpAddr::from([127, 0, 0, 1])].into(),
    });
    Network::new(
        policy,
        Arc::new(SystemDns::new().unwrap()),
        ClientTls::new(
            TrustRoots::Private(vec![ca.cert_der()]),
            None,
            None,
            Arc::new(SystemClock),
        )
        .unwrap(),
    )
}
async fn statement(network: &Network, port: u16) -> rtk_net::HttpResponse {
    network
        .send(
            HttpRequest::new(
                "GET".parse().unwrap(),
                Destination::parse(&format!("https://127.0.0.1:{port}/v1/operator-statement"))
                    .unwrap(),
                zeroize::Zeroizing::new(Vec::new()),
            ),
            Limits::default(),
            SendProgress::default(),
        )
        .await
        .unwrap()
}

async fn run_broker(
    ca: &TestCa,
    store: serde_json::Value,
    authority: serde_json::Value,
    evidence: serde_json::Value,
) {
    let directory = tempfile::tempdir().unwrap();
    let port = rtk_testkit::free_port();
    let certificate = ca.issue_localhost();
    std::fs::write(directory.path().join("cert.pem"), certificate.cert_pem()).unwrap();
    private_file(
        &directory.path().join("key.pem"),
        certificate.key_pem().as_bytes(),
    );
    std::fs::write(directory.path().join("ca.pem"), ca.cert_pem()).unwrap();
    let configuration = json!({
        "server": { "listen": format!("127.0.0.1:{port}"), "tls_cert": "cert.pem", "tls_key": "key.pem" },
        "state": { "dir": directory.path() }, "store": store,
        "journal": { "authority": authority, "evidence": evidence },
        "limits": { "compute_threads": 2 },
        "operator": {
            "operator": "Binary integration fixture", "jurisdiction": "test",
            "client_ip_retention": "test lifetime", "session_log_retention": "test lifetime",
            "audit_log_retention": "test lifetime", "delivery_record_retention": "test lifetime",
            "link_webhook_log_retention": "test lifetime", "join_request_retention": "test lifetime",
            "call_metadata_retention": "test lifetime", "at_rest_encryption": "test fixture only",
            "legal_demand_policy": "test fixture only", "transparency_report_cadence": "test fixture only"
        }
    });
    let file = directory.path().join("broker.toml");
    std::fs::write(&file, toml::to_string(&configuration).unwrap()).unwrap();
    // Structural validation uses the same public contract the executable will consume.
    rtk_broker::BrokerConfig::load(&file).unwrap();
    // PRD §4.9/§5: run the real listener with the backend this fixture exercises.
    // Other process tests rebuild the shared Cargo binary with default features;
    // retain the testkit's feature-specific copy rather than that mutable path.
    let backend = if cfg!(feature = "postgres") {
        "postgres"
    } else {
        "broker"
    };
    let executable = tokio::task::spawn_blocking(move || {
        rtk_testkit::bin_path_with_features("rtkd", "rtkd", &[backend])
    })
    .await
    .unwrap();
    let mut child = tokio::process::Command::new(executable)
        .args(["broker", "--config"])
        .arg(&file)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let client = network(ca, port);
    let response = tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            assert!(
                child.try_wait().unwrap().is_none(),
                "broker exited during startup"
            );
            let request = HttpRequest::new(
                "GET".parse().unwrap(),
                Destination::parse(&format!("https://127.0.0.1:{port}/v1/operator-statement"))
                    .unwrap(),
                zeroize::Zeroizing::new(Vec::new()),
            );
            if let Ok(response) = client
                .send(request, Limits::default(), SendProgress::default())
                .await
            {
                break response;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(response.status.is_success());
    assert_eq!(
        response.headers["content-type"],
        "application/vnd.ratatoskr.operator-statement"
    );
    let operator: rtk_kt::SignedOperatorStatement = rtk_codec::from_slice(&response.body).unwrap();
    assert_eq!(operator.statement.operator, "Binary integration fixture");
    // Another CA must not authenticate the same listener.
    let untrusted = network(&TestCa::new(), port);
    let request = HttpRequest::new(
        "GET".parse().unwrap(),
        Destination::parse(&format!("https://127.0.0.1:{port}/v1/operator-statement")).unwrap(),
        zeroize::Zeroizing::new(Vec::new()),
    );
    assert!(
        untrusted
            .send(request, Limits::default(), SendProgress::default())
            .await
            .is_err()
    );
    assert!(statement(&client, port).await.status.is_success());
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id().unwrap() as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(15), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
}

#[tokio::test]
async fn broker_role_serves_real_tls_with_sqlite() {
    run_broker(
        &TestCa::new(),
        json!({"backend":"sqlite", "path":"primary.db"}),
        json!({"backend":"sqlite", "path":"authority.db"}),
        json!({"backend":"sqlite", "path":"evidence.db"}),
    )
    .await;
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn broker_role_uses_real_postgres_over_tls() {
    let ca = TestCa::new();
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => {
            skip.report();
            return;
        }
    };
    let certificate = ca.issue_localhost();
    let path = cluster.primary().data_dir().to_path_buf();
    cluster.stop("primary").await;
    std::fs::write(path.join("server.crt"), certificate.cert_pem()).unwrap();
    private_file(&path.join("server.key"), certificate.key_pem().as_bytes());
    std::fs::OpenOptions::new()
        .append(true)
        .open(path.join("postgresql.conf"))
        .unwrap()
        .write_all(b"\nssl=on\nssl_min_protocol_version='TLSv1.3'\n")
        .unwrap();
    cluster.restart("primary").await;
    let primary = cluster.create_database().await;
    let authority = cluster.create_database().await;
    let evidence = cluster.create_database().await;
    let store = |database: &str| json!({ "backend": "postgres", "conninfo": format!("host=localhost hostaddr=127.0.0.1 port={} user=postgres dbname={database} connect_timeout=10", cluster.primary().port()), "ca": "ca.pem" });
    run_broker(&ca, store(&primary), store(&authority), store(&evidence)).await;
}
