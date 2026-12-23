//! Temporary PostgreSQL clusters: single server, synchronous standbys, failover, teardown.

use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use rtk_testkit::{PgCluster, PgNode};
use tokio_postgres::NoTls;

macro_rules! cluster {
    ($start:expr) => {
        match $start.await {
            Ok(cluster) => cluster,
            Err(skip) => return skip.report(),
        }
    };
}

/// Polls `query` (returning one bigint) on `node` until it yields `want`; on a standby the
/// table may not be replayed yet, so errors count as "not yet".
async fn wait_for_count(node: &PgNode, db: &str, query: &str, want: i64) {
    let client = node.connect(db).await;
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let got = client
            .query_one(query, &[])
            .await
            .map(|row| row.get::<_, i64>(0));
        if matches!(got, Ok(n) if n == want) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{} still answers {got:?}, want {want}",
            node.name()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn accepts_tcp(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok()
}

/// Runs `work` as a task and returns the message it panics with.
async fn panic_message(work: impl Future<Output = ()> + Send + 'static) -> String {
    let payload = tokio::spawn(work)
        .await
        .expect_err("the task panics")
        .into_panic();
    match payload.downcast::<String>() {
        Ok(message) => *message,
        Err(payload) => payload
            .downcast::<&str>()
            .map(|m| (*m).to_owned())
            .unwrap_or_default(),
    }
}

/// A replicated cluster where `s1` missed the last acknowledged commit (`t` holds 1 and 2;
/// `s1` stopped before 2 was written, so only `s2` acknowledged it), with the primary stopped
/// and `s1` running again. Returns the database name.
async fn s1_misses_a_commit(pg: &mut PgCluster) -> String {
    let db = pg.create_database().await;
    let client = pg.connect(&db).await;
    client
        .batch_execute("CREATE TABLE t (v int); INSERT INTO t VALUES (1)")
        .await
        .expect("write");
    for standby in ["s1", "s2"] {
        wait_for_count(pg.node(standby), &db, "SELECT count(*) FROM t", 1).await;
    }
    pg.stop("s1").await;
    client
        .execute("INSERT INTO t VALUES (2)", &[])
        .await
        .expect("acknowledged by s2");
    pg.stop("primary").await;
    pg.restart("s1").await;
    db
}

#[tokio::test]
async fn single_server_gives_each_test_its_own_database() {
    let pg = cluster!(PgCluster::start());
    let (a, b) = (pg.create_database().await, pg.create_database().await);
    assert_ne!(a, b);

    let client = pg.connect(&a).await;
    client
        .batch_execute("CREATE TABLE t (v int); INSERT INTO t VALUES (7)")
        .await
        .expect("write");
    let v: i32 = client
        .query_one("SELECT v FROM t", &[])
        .await
        .expect("read")
        .get(0);
    assert_eq!(v, 7);

    let other = pg.connect(&b).await;
    assert!(
        other.query_one("SELECT v FROM t", &[]).await.is_err(),
        "databases are separate"
    );
    let checksums: String = client
        .query_one("SHOW data_checksums", &[])
        .await
        .expect("show")
        .get(0);
    assert_eq!(checksums, "on");
    for (setting, want) in [
        ("fsync", "off"),
        ("full_page_writes", "off"),
        ("synchronous_commit", "off"),
    ] {
        let value: String = client
            .query_one(&format!("SHOW {setting}"), &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(value, want, "{setting}");
    }
}

#[tokio::test]
async fn acknowledged_wal_survives_a_process_crash_without_fsync() {
    let mut pg = cluster!(PgCluster::start());
    let db = pg.create_database().await;
    let client = pg.connect(&db).await;
    // Like rtk-store-pg, require WAL to leave PostgreSQL's userspace buffers before ack.
    // fsync protects against OS/power failure; the OS page cache survives a process crash.
    client
        .batch_execute(
            "SET synchronous_commit = on; CREATE TABLE t (v int); INSERT INTO t VALUES (7)",
        )
        .await
        .expect("acknowledged commit");
    pg.stop("primary").await;
    pg.restart("primary").await;
    let value: i32 = pg
        .connect(&db)
        .await
        .query_one("SELECT v FROM t", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(value, 7);
}

#[tokio::test]
async fn stopped_cluster_keeps_its_port_reserved_until_restart() {
    let mut pg = cluster!(PgCluster::start());
    let port = pg.primary().port();

    pg.stop("primary").await;
    assert!(
        TcpListener::bind(("127.0.0.1", port)).is_err(),
        "the stopped cluster still owns its published port until restart"
    );

    assert!(
        !accepts_tcp(port),
        "a reservation must not accept connections to a stopped server"
    );
    pg.restart("primary").await;
    assert!(
        accepts_tcp(pg.primary().port()),
        "the restarted server accepts its current port"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn replicated_restart_repoints_standbys_after_a_port_collision() {
    use tokio::net::TcpSocket;

    let mut pg = cluster!(PgCluster::start_replicated());
    let old_port = pg.primary().port();
    // Authentication completes before connect returns. Keep its driver unpolled so this
    // live client cannot finish the server's TCP close during the crash-style stop.
    let (client, connection) = pg
        .primary()
        .config("postgres")
        .connect(NoTls)
        .await
        .expect("a live primary session");
    pg.stop("primary").await;

    // On Linux the server-side connection prevents a non-reuse stopped-port reservation,
    // while a reuse-address listener can occupy the port and force the restart fallback.
    let blocker = TcpSocket::new_v4().expect("collision socket");
    blocker.set_reuseaddr(true).expect("reuse the stopped port");
    blocker
        .bind(([127, 0, 0, 1], old_port).into())
        .expect("the live session prevented the stopped-port reservation");
    let blocker = blocker.listen(1).expect("occupy the old primary port");
    drop(client);
    drop(connection);

    pg.restart("primary").await;
    let new_port = pg.primary().port();
    assert_ne!(new_port, old_port, "the occupied port forced a fresh port");
    assert_eq!(pg.config("postgres").get_ports()[0], new_port);
    drop(blocker);

    let db = pg.create_database().await;
    pg.connect(&db)
        .await
        .batch_execute(
            "CREATE TABLE restart_probe (value integer); INSERT INTO restart_probe VALUES (7)",
        )
        .await
        .expect("synchronous write on the restarted primary");
    for name in ["s1", "s2"] {
        wait_for_count(
            pg.node(name),
            &db,
            "SELECT count(*) FROM restart_probe WHERE value = 7",
            1,
        )
        .await;
    }
}

#[tokio::test]
async fn dropping_a_cluster_stops_its_server_and_removes_its_files() {
    let pg = cluster!(PgCluster::start());
    let (port, data) = (pg.primary().port(), pg.primary().data_dir().to_path_buf());
    assert!(accepts_tcp(port) && data.is_dir());

    drop(pg);

    assert!(!accepts_tcp(port), "server stopped");
    assert!(!data.exists(), "data directory removed");
}

#[tokio::test]
async fn a_panicking_test_still_tears_its_cluster_down() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let pg = match PgCluster::start().await {
            Ok(pg) => pg,
            Err(skip) => return skip.report(),
        };
        tx.send((pg.primary().port(), pg.primary().data_dir().to_path_buf()))
            .expect("send");
        panic!("test failure while the cluster runs");
    });

    let failure = task.await.expect_err("the task panicked");
    assert!(failure.is_panic());
    let Ok((port, data)) = rx.await else {
        return; // skipped: PostgreSQL unavailable
    };
    assert!(!accepts_tcp(port), "server stopped");
    assert!(!data.exists(), "data directory removed");
}

#[tokio::test]
async fn commits_wait_for_a_synchronous_standby() {
    let mut pg = cluster!(PgCluster::start_replicated());
    let db = pg.create_database().await;
    let client = pg.connect(&db).await;
    client
        .batch_execute("CREATE TABLE t (v int); INSERT INTO t VALUES (1)")
        .await
        .expect("write");
    let names: String = client
        .query_one("SHOW synchronous_standby_names", &[])
        .await
        .expect("show")
        .get(0);
    assert_eq!(names, "ANY 1 (s1, s2)");
    for name in ["primary", "s1", "s2"] {
        let node = pg.node(name).connect(&db).await;
        for (setting, want) in [
            ("fsync", "off"),
            ("full_page_writes", "off"),
            ("synchronous_commit", "on"),
        ] {
            let value: String = node
                .query_one(&format!("SHOW {setting}"), &[])
                .await
                .unwrap()
                .get(0);
            assert_eq!(value, want, "{name}: {setting}");
        }
    }
    for standby in ["s1", "s2"] {
        wait_for_count(pg.node(standby), &db, "SELECT count(*) FROM t", 1).await;
    }

    pg.stop("s1").await;
    pg.stop("s2").await;
    let pid: i32 = client
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let observer = pg.connect(&db).await;
    let mut blocked =
        tokio::spawn(async move { client.execute("INSERT INTO t VALUES (2)", &[]).await });
    // Observe PostgreSQL waiting for replication; a sleeping or unscheduled task does not
    // prove that the INSERT reached COMMIT. The timeout is only a liveness watchdog.
    let waiting = async {
        loop {
            let row = observer
                .query_one(
                    "SELECT wait_event FROM pg_stat_activity WHERE pid = $1",
                    &[&pid],
                )
                .await
                .unwrap();
            if row.get::<_, Option<String>>(0).as_deref() == Some("SyncRep") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::select! {
        result = &mut blocked => panic!("commit completed with no standby: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(300), waiting) => {
            result.expect("INSERT must reach the synchronous replication wait");
        }
    }

    pg.restart("s2").await;
    let inserted = tokio::time::timeout(Duration::from_secs(300), blocked)
        .await
        .expect("commit acknowledged once a standby is back")
        .expect("task")
        .expect("insert");
    assert_eq!(inserted, 1);
    wait_for_count(pg.node("s2"), &db, "SELECT count(*) FROM t", 2).await;
}

#[tokio::test]
async fn promoted_standby_takes_writes_and_the_other_standby_follows_it() {
    let mut pg = cluster!(PgCluster::start_replicated());
    let db = pg.create_database().await;
    pg.connect(&db)
        .await
        .batch_execute("CREATE TABLE t (v int); INSERT INTO t VALUES (1)")
        .await
        .expect("write");
    for standby in ["s1", "s2"] {
        wait_for_count(pg.node(standby), &db, "SELECT count(*) FROM t", 1).await;
    }

    pg.stop("primary").await;
    pg.promote("s1").await;

    assert_eq!(pg.primary().name(), "s1");
    assert!(!pg.node("s1").is_standby() && pg.node("s2").is_standby());
    let (client, connection) = pg
        .config(&db)
        .connect(NoTls)
        .await
        .expect("multi-host connect");
    tokio::spawn(connection);
    let in_recovery: bool = client
        .query_one("SELECT pg_is_in_recovery()", &[])
        .await
        .expect("query")
        .get(0);
    assert!(!in_recovery, "read-write target lands on the new primary");
    client
        .execute("INSERT INTO t VALUES (2)", &[])
        .await
        .expect("synchronous commit on the new primary");
    wait_for_count(pg.node("s2"), &db, "SELECT count(*) FROM t", 2).await;

    let message = panic_message(async move { pg.restart("primary").await }).await;
    assert!(
        message.contains("primary was deposed by a promotion"),
        "{message}"
    );
}

#[tokio::test]
async fn promotion_while_the_primary_runs_is_refused() {
    let mut pg = cluster!(PgCluster::start_replicated());

    let message = panic_message(async move { pg.promote("s1").await }).await;

    assert!(message.contains("stop the primary primary"), "{message}");
}

#[tokio::test]
async fn promotion_of_a_standby_missing_an_acknowledged_commit_is_refused() {
    let mut pg = cluster!(PgCluster::start_replicated());
    s1_misses_a_commit(&mut pg).await;

    let message = panic_message(async move { pg.promote("s1").await }).await;

    assert!(message.contains("s1 is behind standby s2"), "{message}");
}

#[tokio::test]
async fn promoting_the_most_advanced_standby_keeps_every_acknowledged_commit() {
    let mut pg = cluster!(PgCluster::start_replicated());
    let db = s1_misses_a_commit(&mut pg).await;

    pg.promote("s2").await;

    let count: i64 = pg
        .connect(&db)
        .await
        .query_one("SELECT count(*) FROM t", &[])
        .await
        .expect("read")
        .get(0);
    assert_eq!(count, 2);
    wait_for_count(pg.node("s1"), &db, "SELECT count(*) FROM t", 2).await;
}

/// Runs this test binary's ignored `skip_probe` test with PostgreSQL made unfindable, recording
/// results in `results` (never in the results directory of the run that started this test).
fn run_probe(allow_skip: bool, results: &Path) -> std::process::Output {
    let mut cmd = Command::new(std::env::current_exe().expect("test executable"));
    cmd.args(["--ignored", "--exact", "skip_probe", "--nocapture"])
        .env("RTK_PG_BIN", "/nonexistent/rtk-testkit-pg-bin")
        .env("RTK_RESULTS_DIR", results);
    if allow_skip {
        cmd.env("RTK_ALLOW_SKIP_PG", "1");
    } else {
        cmd.env_remove("RTK_ALLOW_SKIP_PG");
    }
    cmd.output().expect("run the probe")
}

#[test]
fn missing_postgres_fails_the_test_unless_skipping_is_allowed() {
    let results = tempfile::tempdir().expect("results directory");
    let record = results.path().join("postgres-skipped");

    let failed = run_probe(false, results.path());
    let output = String::from_utf8_lossy(&failed.stdout).into_owned()
        + &String::from_utf8_lossy(&failed.stderr);
    assert!(!failed.status.success(), "{output}");
    assert!(
        output.contains("`initdb` not found in RTK_PG_BIN"),
        "{output}"
    );
    assert!(output.contains("RTK_ALLOW_SKIP_PG=1"), "{output}");
    assert!(!record.exists(), "a failure is not a skip");

    let skipped = run_probe(true, results.path());
    let output = String::from_utf8_lossy(&skipped.stderr);
    assert!(skipped.status.success(), "{output}");
    assert!(output.contains("SKIPPED"), "{output}");
    let recorded = std::fs::read_to_string(&record).expect("the skip is recorded");
    assert!(
        recorded.starts_with("skip_probe\t") && recorded.contains("`initdb` not found"),
        "{recorded:?}"
    );
    assert_eq!(recorded.lines().count(), 1);
}

#[tokio::test]
#[ignore = "run by missing_postgres_fails_the_test_unless_skipping_is_allowed"]
async fn skip_probe() {
    let _pg = cluster!(PgCluster::start());
    panic!("PostgreSQL was found although RTK_PG_BIN points nowhere");
}

/// Set for the copy of this test binary that `a_killed_test_leaves_no_server` starts and kills.
const HOLD_ENV: &str = "RTK_TEST_HOLD_CLUSTER";

#[tokio::test]
async fn a_killed_test_leaves_no_server() {
    use std::io::{BufRead as _, BufReader};
    const NAME: &str = "a_killed_test_leaves_no_server";

    let pg = cluster!(PgCluster::start());
    if std::env::var_os(HOLD_ENV).is_some() {
        println!(
            "\nholding {} {}",
            pg.primary().port(),
            pg.primary().data_dir().display()
        );
        std::future::pending::<()>().await;
    }
    drop(pg);

    let mut holder = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--nocapture"])
        .env(HOLD_ENV, "1")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let held = BufReader::new(holder.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .find_map(|line| line.strip_prefix("holding ").map(str::to_owned));
    let held = held.expect("the holder starts its cluster");
    let (port, data) = held.split_once(' ').unwrap();
    let (port, root) = (port.parse().unwrap(), Path::new(data).parent().unwrap());
    assert!(accepts_tcp(port) && root.is_dir());

    holder.kill().unwrap();
    holder.wait().unwrap();

    let deadline = Instant::now() + Duration::from_secs(60);
    while accepts_tcp(port) || root.exists() {
        assert!(
            Instant::now() < deadline,
            "the killed test's server on port {port} or its directory {} remains",
            root.display()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
