//! PRD §19, §25 C3: a PostgreSQL server that takes neither a password nor an address as proof
//! knows the broker by its TLS client certificate, at every connection the shipped program makes.
//! Whatever is wrong with that certificate is said where the operator looks first.
mod common;

use common::*;
use rtk_broker::config::ClientCertificate;
use rtk_testkit::{ServerCert, TestCa};
use std::path::Path;

/// From here on the server lets `broker` in with a certificate of `ca` that carries that name.
async fn require_certificates(pg: &mut PgEnv, ca: &TestCa) {
    pg.execute(&pg.primary, "CREATE ROLE broker LOGIN").await;
    for database in [&pg.primary, &pg.authority, &pg.evidence, &pg.leases] {
        pg.execute(
            &pg.primary,
            &format!("ALTER DATABASE {database} OWNER TO broker"),
        )
        .await;
    }
    pg.cluster.stop("primary").await;
    let data = pg.cluster.primary().data_dir().to_owned();
    std::fs::write(data.join("clients.crt"), ca.cert_pem()).unwrap();
    let rules = std::fs::read_to_string(data.join("pg_hba.conf")).unwrap();
    std::fs::write(
        data.join("pg_hba.conf"),
        format!("hostssl all broker 127.0.0.1/32 cert\nhost all broker all reject\n{rules}"),
    )
    .unwrap();
    let settings = std::fs::read_to_string(data.join("postgresql.conf")).unwrap();
    std::fs::write(
        data.join("postgresql.conf"),
        format!("{settings}\nssl_ca_file='clients.crt'\n"),
    )
    .unwrap();
    pg.cluster.restart("primary").await;
}

fn show(state: &Path, certificate: &ServerCert) {
    std::fs::write(state.join("broker.pem"), certificate.cert_pem()).unwrap();
    private_file(&state.join("broker.key"), certificate.key_pem().as_bytes());
}

/// What the program says when it refuses to start.
async fn refused(config: &Path) -> String {
    let binary = option_env!("CARGO_BIN_EXE_rtk-broker")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| rtk_testkit::bin_path("rtk-broker", "rtk-broker"));
    let output = tokio::process::Command::new(binary)
        .arg(config)
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(std::time::Duration::from_secs(120), output)
        .await
        .expect("the broker does not start")
        .unwrap();
    assert!(!output.status.success());
    String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_database_knows_the_broker_by_its_certificate_alone() {
    let Some(mut env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let clients = TestCa::new();
    require_certificates(env.pg.as_mut().unwrap(), &clients).await;
    let pg = env.pg.as_ref().unwrap();
    let state = env.path("broker");
    let lease = format!(
        "[lease]\ncoordinator = \"postgres\"\nconninfo = \"{}\"\nca = \"ca.pem\"\nttl_ms = 6000\n",
        pg.conninfo(&pg.leases)
    );
    let config = write_config(&env, &state, &lease);
    let without = std::fs::read_to_string(&config)
        .unwrap()
        .replace("user=postgres", "user=broker");
    let client = "client = { tls_cert = \"broker.pem\", tls_key = \"broker.key\" }\n";
    let shown = without.replace(
        "\nca = \"ca.pem\"\n",
        &format!("\nca = \"ca.pem\"\n{client}"),
    );
    assert_eq!(shown.matches(client).count(), 4, "each store and the lease");

    std::fs::write(&config, &without).unwrap();
    let said = refused(&config).await;
    assert!(
        said.contains("client certificate") && said.contains("client = {"),
        "{said}"
    );

    std::fs::write(&config, &shown).unwrap();
    let said = refused(&config).await;
    assert!(said.contains("broker.pem"), "the missing file: {said}");

    show(&state, &clients.issue_client("broker"));
    extra_reader(&state.join("broker.key"), true);
    let said = refused(&config).await;
    assert!(said.contains("broker.key"), "an open key: {said}");
    extra_reader(&state.join("broker.key"), false);

    show(&state, &env.ca.issue_client("broker"));
    let said = refused(&config).await;
    assert!(said.contains("ssl_ca_file"), "a stranger's issuer: {said}");

    show(&state, &clients.issue_client("somebody"));
    let said = refused(&config).await;
    assert!(
        said.contains("certificate authentication failed"),
        "another name: {said}"
    );

    // Every connection needs it, and the last one is as plain about it as the first.
    show(&state, &clients.issue_client("broker"));
    for part in ["[journal.authority]", "[journal.evidence]", "[lease]"] {
        let (before, after) = shown.split_once(part).unwrap();
        let bare = format!("{before}{part}{}", after.replacen(client, "", 1));
        std::fs::write(&config, bare).unwrap();
        let said = refused(&config).await;
        assert!(said.contains("client certificate"), "{part}: {said}");
    }

    std::fs::write(&config, &shown).unwrap();
    let broker = Process::spawn(&config, None, false).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut owner).await;
    send_text(&mut owner, space, 0, b"stored for a certificate").await;
    owner.close().await;
    broker.stop().await;
}

#[tokio::test]
async fn a_renewed_certificate_serves_the_next_connection() {
    let Some(mut env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let clients = TestCa::new();
    require_certificates(env.pg.as_mut().unwrap(), &clients).await;
    let pg = env.pg.as_ref().unwrap();
    let state = env.path("broker");
    broker_directory(&state);
    std::fs::write(state.join("ca.pem"), env.ca.cert_pem()).unwrap();
    show(&state, &clients.issue_client("broker"));
    let client = ClientCertificate {
        tls_cert: "broker.pem".into(),
        tls_key: "broker.key".into(),
    };
    let conninfo = pg
        .conninfo(&pg.primary)
        .replace("user=postgres", "user=broker");
    let pool = rtk_broker::pg::open(&state, &conninfo, Path::new("ca.pem"), Some(&client), 3)
        .await
        .unwrap();
    let _first = pool.get().await.unwrap();
    show(&state, &env.ca.issue_client("broker"));
    assert!(
        pool.get().await.is_err(),
        "the server trusts another issuer"
    );
    show(&state, &clients.issue_client("broker"));
    let second = pool.get().await.unwrap();
    let user: String = second
        .query_one("SELECT current_user::text", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(user, "broker");
}
