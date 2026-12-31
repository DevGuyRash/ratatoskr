//! Temporary PostgreSQL clusters (PRD §19, Appendix C3).

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tokio::net::TcpSocket;
use tokio::process::Command;
use tokio_postgres::config::TargetSessionAttrs;
use tokio_postgres::{Client, Config, NoTls};

use crate::tls::{ServerCert, TestCa};

const BIN_ENV: &str = "RTK_PG_BIN";
const SKIP_ENV: &str = "RTK_ALLOW_SKIP_PG";
/// Directory where tests record results for the build's evidence; `cargo xtask ci` sets it.
const RESULTS_ENV: &str = "RTK_RESULTS_DIR";
/// File in [`RESULTS_ENV`] listing the tests that skipped PostgreSQL, one `<test>\t<reason>`
/// line each (read by `xtask::results`).
const SKIPPED_FILE: &str = "postgres-skipped";
const MIN_MAJOR: u32 = 17;
const STANDBYS: [&str; 2] = ["s1", "s2"];
const START_TIMEOUT: Duration = Duration::from_secs(600);
const READY_TIMEOUT: Duration = Duration::from_secs(300);

/// PostgreSQL is unavailable and `RTK_ALLOW_SKIP_PG=1` allows the test to skip.
#[derive(Debug)]
pub struct Skip {
    reason: String,
}

impl Skip {
    /// Reports the skip on stderr and, when `RTK_RESULTS_DIR` is set (`cargo xtask ci` sets
    /// it), records it there, so the build reports PostgreSQL as unproven instead of passing.
    /// Call it as the test's last act (`return skip.report();`).
    ///
    /// # Panics
    ///
    /// Panics when the skip cannot be recorded: an unrecorded skip would pass silently.
    pub fn report(self) {
        eprintln!(
            "SKIPPED (PostgreSQL unproven in this build): {}",
            self.reason
        );
        let Some(dir) = std::env::var_os(RESULTS_ENV) else {
            return;
        };
        let path = Path::new(&dir).join(SKIPPED_FILE);
        let test = std::thread::current()
            .name()
            .unwrap_or("unnamed test")
            .to_owned();
        let line = format!("{test}\t{}\n", self.reason.replace(['\t', '\n'], " "));
        std::fs::create_dir_all(&dir)
            .and_then(|()| {
                use std::io::Write as _;
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)?
                    .write_all(line.as_bytes())
            })
            .unwrap_or_else(|e| {
                panic!(
                    "cannot record the PostgreSQL skip in {}: {e}",
                    path.display()
                )
            });
    }
}

impl fmt::Display for Skip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

/// A temporary PostgreSQL cluster of one server, or of a primary and two synchronous standbys.
///
/// [`PgCluster::start`] runs one server. [`PgCluster::start_replicated`] runs the replication
/// settings of the C3 reference layout as three local processes on loopback: a primary and two
/// streaming-replication standbys `s1` and `s2` with `synchronous_commit = on` and
/// `synchronous_standby_names = 'ANY 1 (s1, s2)'`, so a commit is acknowledged only once one
/// standby has written its WAL. It is not the C3 deployment: there is no Patroni, etcd, watchdog,
/// WAL archive or second failure domain, and [`PgCluster::promote`] plays the failover
/// manager's part. Tests on it show how code behaves under synchronous replication and
/// failover; they are not the `operationally-tested` evidence (drills on a real deployment)
/// that C3 failover and restore claims need. An independent journal cluster, which shares
/// nothing with the primary database, is a second `PgCluster`: each has its own processes,
/// ports and directories.
///
/// Servers listen on `127.0.0.1` only (no Unix sockets), trust local connections as user
/// `postgres`, and run with data checksums on. These disposable clusters disable `fsync` and
/// `full_page_writes`: they test process crashes, not OS crashes or power loss. Standalone
/// clusters also default to `synchronous_commit = off`; a session testing acknowledged writes
/// across a server crash must set it to `on` (as rtk-store-pg does). Replicated clusters keep
/// `synchronous_commit = on` so acknowledgments still wait for a standby's WAL write.
///
/// PostgreSQL is required: the binaries come from `RTK_PG_BIN` (a bin directory) or `PATH`, and
/// must be version 17 or later. When they are missing the constructors panic with instructions,
/// unless `RTK_ALLOW_SKIP_PG=1`, in which case they return a [`Skip`] that the test reports:
///
/// ```no_run
/// # async fn example() {
/// let pg = match rtk_testkit::PgCluster::start().await {
///     Ok(pg) => pg,
///     Err(skip) => return skip.report(),
/// };
/// let db = pg.create_database().await;
/// let client = pg.connect(&db).await;
/// # drop(client);
/// # }
/// ```
///
/// Dropping a cluster stops every server immediately and removes its directories, also while a
/// test panics. A test process that is killed runs no destructors, so a small watching process
/// does the same for it.
pub struct PgCluster {
    // Field order matters: nodes stop (on drop) before the watch ends, and their directories are
    // removed last.
    nodes: Vec<PgNode>,
    _watch: OrphanWatch,
    primary: usize,
    databases: AtomicU32,
    _dir: TempDir,
}

impl PgCluster {
    /// Starts a single server.
    pub async fn start() -> Result<Self, Skip> {
        let bins = PgBins::locate()?;
        let dir = scratch_dir();
        let watch = OrphanWatch::start(&bins.pg_ctl, dir.path());
        let primary = PgNode::init_primary(&bins, dir.path(), None).await;
        Ok(Self {
            nodes: vec![primary],
            _watch: watch,
            primary: 0,
            databases: AtomicU32::new(0),
            _dir: dir,
        })
    }

    /// Starts a primary with two synchronous standbys `s1` and `s2` (`ANY 1 (s1, s2)`), and
    /// returns once both stream from the primary.
    pub async fn start_replicated() -> Result<Self, Skip> {
        let bins = PgBins::locate()?;
        let dir = scratch_dir();
        let watch = OrphanWatch::start(&bins.pg_ctl, dir.path());
        let names = STANDBYS.join(", ");
        let primary =
            PgNode::init_primary(&bins, dir.path(), Some(&format!("ANY 1 ({names})"))).await;
        let mut nodes = vec![primary];
        for name in STANDBYS {
            let standby = PgNode::clone_standby(&bins, dir.path(), &nodes[0], name).await;
            nodes.push(standby);
        }
        let cluster = Self {
            nodes,
            _watch: watch,
            primary: 0,
            databases: AtomicU32::new(0),
            _dir: dir,
        };
        cluster.wait_streaming(&STANDBYS).await;
        Ok(cluster)
    }

    /// The current primary.
    pub fn primary(&self) -> &PgNode {
        &self.nodes[self.primary]
    }

    /// The node named `name` (`primary`, `s1` or `s2`; names do not change on promotion).
    ///
    /// # Panics
    ///
    /// Panics when there is no such node.
    pub fn node(&self, name: &str) -> &PgNode {
        &self.nodes[self.index(name)]
    }

    /// Connection settings for database `db` over every node, choosing whichever accepts
    /// writes (`target_session_attrs=read-write`), as the C3 broker nodes connect.
    pub fn config(&self, db: &str) -> Config {
        let mut config = Config::new();
        for node in &self.nodes {
            config.host("127.0.0.1").port(node.port);
        }
        config
            .user("postgres")
            .dbname(db)
            .target_session_attrs(TargetSessionAttrs::ReadWrite)
            .connect_timeout(Duration::from_secs(10));
        config
    }

    /// Connects to database `db` on the current primary.
    pub async fn connect(&self, db: &str) -> Client {
        self.primary().connect(db).await
    }

    /// Creates a fresh, uniquely named database on the primary and returns its name once every
    /// running standby has replayed it (a synchronous commit only waits for one standby to
    /// flush it).
    pub async fn create_database(&self) -> String {
        let name = format!(
            "test_{}",
            self.databases.fetch_add(1, Ordering::Relaxed) + 1
        );
        self.connect("postgres")
            .await
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .await
            .unwrap_or_else(|e| panic!("CREATE DATABASE {name} failed: {}", describe(&e)));
        for standby in self.nodes.iter().filter(|n| n.standby && n.running) {
            let deadline = Instant::now() + READY_TIMEOUT;
            while let Err(e) = standby.config(&name).connect(NoTls).await {
                assert!(
                    Instant::now() < deadline,
                    "standby {} has not replayed database {name}: {}",
                    standby.name,
                    describe(&e)
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        name
    }

    /// Stops node `name` at once (`pg_ctl stop -m immediate`, like a crash: no checkpoint, and
    /// clients are cut off). The stopped port is reserved on a best-effort basis; an active
    /// client session can leave a TCP `TIME_WAIT` entry that prevents that reservation.
    /// [`PgCluster::restart`] may choose a fresh port if the current one is unavailable, and
    /// updates dependent configurations when it does.
    pub async fn stop(&mut self, name: &str) {
        let i = self.index(name);
        self.nodes[i].stop().await;
    }

    /// Starts a stopped node again with its current configuration.
    ///
    /// If another process acquired its port during shutdown or the reservation handoff, startup
    /// chooses a fresh port and updates standby connections. Obtain new connection settings
    /// from [`PgCluster::config`] or [`PgNode::config`] after restarting.
    ///
    /// # Panics
    ///
    /// Panics when the node is running, or is a primary deposed by [`PgCluster::promote`]
    /// (restarting it would make a second primary).
    pub async fn restart(&mut self, name: &str) {
        let i = self.index(name);
        assert!(!self.nodes[i].running, "{name} is already running");
        assert!(
            !self.nodes[i].deposed,
            "{name} was deposed by a promotion; restarting it would make a second primary"
        );
        let previous_port = self.nodes[i].port;
        self.nodes[i].start().await;
        if i == self.primary && self.nodes[i].port != previous_port {
            // A restart may have moved the primary to a fresh port after a collision. Keep every
            // standby's connection details in sync before asking it to reconnect.
            let primary_port = self.nodes[i].port;
            let followers: Vec<usize> = self
                .nodes
                .iter()
                .enumerate()
                .filter(|(j, node)| *j != i && node.standby)
                .map(|(j, _)| j)
                .collect();
            for &j in &followers {
                self.nodes[j].follow(primary_port);
            }
            for &j in &followers {
                if self.nodes[j].running {
                    self.nodes[j].pg_ctl(&["reload"]).await;
                }
            }
            let running: Vec<&str> = followers
                .iter()
                .filter(|&&j| self.nodes[j].running)
                .map(|&j| self.nodes[j].name)
                .collect();
            self.wait_streaming(&running).await;
        }
    }

    /// Restarts the primary so that it serves TLS 1.3 as `server` and lets in over TLS only whoever
    /// shows a certificate of `clients` with the role's name. [`PgCluster::connect`] stays as it is.
    pub async fn require_certificates(&mut self, server: &ServerCert, clients: &TestCa) {
        let name = self.primary().name;
        let data = self.primary().data_dir().to_path_buf();
        self.stop(name).await;
        let write = |file: &str, text: &str| {
            let path = data.join(file);
            std::fs::write(&path, text).expect("PostgreSQL TLS file");
            #[cfg(unix)]
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .expect("PostgreSQL TLS file mode");
        };
        write("server.crt", server.cert_pem());
        write("server.key", server.key_pem());
        write("clients.crt", &clients.cert_pem());
        write(
            "pg_hba.conf",
            "local all all trust\n\
             hostnossl all all 127.0.0.1/32 trust\n\
             hostssl all all 127.0.0.1/32 cert\n",
        );
        let configuration = data.join("postgresql.conf");
        let mut settings = std::fs::read_to_string(&configuration).expect("postgresql.conf");
        settings
            .push_str("\nssl=on\nssl_min_protocol_version='TLSv1.3'\nssl_ca_file='clients.crt'\n");
        std::fs::write(&configuration, settings).expect("postgresql.conf");
        self.restart(name).await;
    }

    /// Fails over to standby `name` as a fencing failover manager would, points the other
    /// standbys at it, and returns once the running ones stream from it.
    ///
    /// The current primary must already be stopped, since two primaries would both accept
    /// writes; it is then deposed, and [`PgCluster::restart`] refuses it. With `ANY 1` only the
    /// most advanced standby is sure to hold every acknowledged commit, so `name` must have
    /// received at least as much WAL as every other running standby. A stopped standby is not
    /// compared; if it is ahead, it cannot follow the new primary.
    ///
    /// # Panics
    ///
    /// Panics when the primary is running, when `name` is not a running standby, or when
    /// another running standby is ahead of it.
    pub async fn promote(&mut self, name: &str) {
        let i = self.index(name);
        let old = self.primary;
        assert!(
            !self.nodes[old].running,
            "stop the primary {} before promoting {name}: two primaries would both accept writes",
            self.nodes[old].name
        );
        assert!(
            self.nodes[i].standby && self.nodes[i].running,
            "{name} is not a running standby"
        );
        let reached = self.nodes[i].wal_reached().await;
        for other in self
            .nodes
            .iter()
            .filter(|n| n.standby && n.running && n.name != name)
        {
            let ahead = other.wal_reached().await;
            assert!(
                ahead <= reached,
                "{name} is behind standby {} ({reached} < {ahead} WAL bytes); promoting it would lose acknowledged commits",
                other.name
            );
        }
        self.nodes[i].pg_ctl(&["promote", "-w", "-t", "120"]).await;
        self.nodes[i].standby = false;
        self.nodes[old].deposed = true;
        self.primary = i;
        let primary_port = self.nodes[i].port;
        let mut followers = Vec::new();
        for other in self.nodes.iter().filter(|n| n.standby) {
            other.follow(primary_port);
            if other.running {
                other.pg_ctl(&["reload"]).await;
                followers.push(other.name);
            }
        }
        self.wait_streaming(&followers).await;
    }

    fn index(&self, name: &str) -> usize {
        self.nodes
            .iter()
            .position(|n| n.name == name)
            .unwrap_or_else(|| panic!("no PostgreSQL node named {name}"))
    }

    async fn wait_streaming(&self, names: &[&str]) {
        if names.is_empty() {
            return;
        }
        let client = self.connect("postgres").await;
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            let rows = client
                .query(
                    "SELECT application_name FROM pg_stat_replication WHERE state = 'streaming'",
                    &[],
                )
                .await
                .unwrap_or_else(|e| panic!("cannot read pg_stat_replication: {}", describe(&e)));
            let streaming: Vec<String> = rows.iter().map(|r| r.get(0)).collect();
            if names.iter().all(|n| streaming.iter().any(|s| s == n)) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "standbys {names:?} not streaming from {} within {READY_TIMEOUT:?} (streaming: {streaming:?}); a standby ahead of a promoted node cannot follow it\n{}",
                self.primary().name,
                self.nodes
                    .iter()
                    .map(|n| n.log_tail())
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Stops a cluster's servers and removes its directories when this process ends without dropping
/// the cluster. A server started by `pg_ctl` outlives whoever started it, so a killed test would
/// otherwise leave it running. The watching process waits on its standard input, whose other end
/// only this process holds: it reads end-of-file once this process is gone, however it ended.
struct OrphanWatch(std::process::Child);

impl OrphanWatch {
    fn start(pg_ctl: &Path, dir: &Path) -> Self {
        #[cfg(unix)]
        let mut command = {
            use std::os::unix::process::CommandExt as _;
            let mut command = std::process::Command::new("sh");
            command
                .arg("-c")
                .arg(
                    "read -r _; for pid in \"$2\"/*/postmaster.pid; do \
                     \"$1\" stop -s -m immediate -D \"${pid%/postmaster.pid}\"; done; rm -rf \"$2\"",
                )
                .arg("sh")
                .arg(pg_ctl)
                .arg(dir)
                // A signal to the test's process group must not end the watch as well.
                .process_group(0);
            command
        };
        #[cfg(windows)]
        let mut command = {
            use std::os::windows::process::CommandExt as _;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
            let mut command = std::process::Command::new("cmd");
            command
                .raw_arg(format!(
                    "/d /s /c \"set /p _= & (for /d %d in (\"{dir}\\*\") do @if exist \"%d\\postmaster.pid\" \
                     \"{pg_ctl}\" stop -s -m immediate -D \"%d\") & rmdir /s /q \"{dir}\"\"",
                    dir = dir.display(),
                    pg_ctl = pg_ctl.display(),
                ))
                .creation_flags(CREATE_NEW_PROCESS_GROUP);
            command
        };
        let child = command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot watch for an orphaned PostgreSQL: {e}"));
        Self(child)
    }
}

impl Drop for OrphanWatch {
    fn drop(&mut self) {
        // The nodes have stopped. End the watch before it can act on the directory.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One PostgreSQL server of a [`PgCluster`].
pub struct PgNode {
    name: &'static str,
    port: u16,
    // Keep other parallel fixtures from choosing this port during initdb/basebackup.
    port_reservation: Option<TcpSocket>,
    data: PathBuf,
    log: PathBuf,
    pg_ctl: PathBuf,
    running: bool,
    standby: bool,
    deposed: bool,
}

impl PgNode {
    /// `primary`, `s1` or `s2`.
    pub fn name(&self) -> &str {
        self.name
    }

    /// The loopback TCP port the server listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether the server is a standby (in recovery, following the primary).
    pub fn is_standby(&self) -> bool {
        self.standby
    }

    /// The server's data directory (removed when the cluster is dropped).
    pub fn data_dir(&self) -> &Path {
        &self.data
    }

    /// Connection settings for database `db` on this server.
    pub fn config(&self, db: &str) -> Config {
        let mut config = Config::new();
        config
            .host("127.0.0.1")
            .port(self.port)
            .user("postgres")
            .dbname(db)
            .connect_timeout(Duration::from_secs(10));
        config
    }

    /// Connects to database `db` on this server. The connection's driver task ends when the
    /// returned client is dropped.
    ///
    /// # Panics
    ///
    /// Panics when the connection fails; use [`PgNode::config`] to test connection failures.
    pub async fn connect(&self, db: &str) -> Client {
        let (client, connection) = self.config(db).connect(NoTls).await.unwrap_or_else(|e| {
            panic!("cannot connect to {db} on {}: {}", self.name, describe(&e))
        });
        tokio::spawn(connection);
        client
    }

    async fn init_primary(bins: &PgBins, dir: &Path, sync_standbys: Option<&str>) -> Self {
        let mut node = Self::new(bins, dir, "primary");
        run(
            Command::new(&bins.initdb)
                .arg("--pgdata")
                .arg(&node.data)
                .args(["--username=postgres", "--auth=trust", "--encoding=UTF8"])
                .args(["--no-locale", "--data-checksums", "--no-sync"])
                .arg("--no-instructions"),
            "initdb",
        )
        .await;
        let mut conf = String::from(
            "\n# rtk-testkit\n\
             listen_addresses = '127.0.0.1'\n\
             unix_socket_directories = ''\n\
             fsync = off\n\
             full_page_writes = off\n\
             synchronous_commit = off\n\
             wal_keep_size = '256MB'\n",
        );
        if let Some(names) = sync_standbys {
            conf.push_str(&format!(
                "synchronous_commit = on\nsynchronous_standby_names = '{names}'\n"
            ));
        }
        append(&node.data.join("postgresql.conf"), &conf);
        node.start().await;
        node
    }

    async fn clone_standby(
        bins: &PgBins,
        dir: &Path,
        primary: &PgNode,
        name: &'static str,
    ) -> Self {
        let mut node = Self::new(bins, dir, name);
        run(
            Command::new(&bins.pg_basebackup)
                .args(["--host=127.0.0.1", "--username=postgres"])
                .arg(format!("--port={}", primary.port))
                .arg("--pgdata")
                .arg(&node.data)
                .args(["--wal-method=stream", "--checkpoint=fast", "--no-sync"]),
            "pg_basebackup",
        )
        .await;
        std::fs::write(node.data.join("standby.signal"), "")
            .unwrap_or_else(|e| panic!("cannot write standby.signal for {name}: {e}"));
        node.standby = true;
        node.follow(primary.port);
        node.start().await;
        node
    }

    fn new(bins: &PgBins, dir: &Path, name: &'static str) -> Self {
        let (port, reservation) = reserve_port();
        Self {
            name,
            port,
            port_reservation: Some(reservation),
            data: dir.join(name),
            log: dir.join(format!("{name}.log")),
            pg_ctl: bins.pg_ctl.clone(),
            running: false,
            standby: false,
            deposed: false,
        }
    }

    /// Points this standby at the primary on `primary_port`, under its own name as
    /// `application_name` (what `synchronous_standby_names` matches). The last setting in the
    /// file wins, so a later call re-points it.
    fn follow(&self, primary_port: u16) {
        append(
            &self.data.join("postgresql.auto.conf"),
            &format!(
                "primary_conninfo = 'host=127.0.0.1 port={primary_port} user=postgres application_name={}'\n",
                self.name
            ),
        );
    }

    async fn start(&mut self) {
        // A reservation normally keeps this port stable across a stop/restart. If acquiring the
        // reservation lost a race with an unrelated process, a bind failure gets a fresh port;
        // the cluster updates dependent replication connection details after start.
        let mut port_retries = 5;
        loop {
            let port = format!("-p {}", self.port);
            let log_offset = std::fs::metadata(&self.log).map_or(0, |m| m.len());
            drop(self.port_reservation.take());
            // pg_ctl may time out after launching the postmaster. Teardown owns it even
            // when startup fails. A bind failure below has already exited the postmaster.
            self.running = true;
            // Waiting for EOF on pg_ctl output pipes can block until the
            // server itself exits on Windows. Wait for pg_ctl's status only.
            let diagnostics = self.log.with_extension("pg_ctl.log");
            let output = std::fs::File::create(&diagnostics).expect("create pg_ctl diagnostics");
            let status = Command::new(&self.pg_ctl)
                .args(["start", "-s", "-w", "-t"])
                .arg(START_TIMEOUT.as_secs().to_string())
                .arg("-D")
                .arg(&self.data)
                .arg("-l")
                .arg(&self.log)
                .args(["-o", &port])
                .stdin(std::process::Stdio::null())
                .stderr(output.try_clone().expect("copy pg_ctl diagnostics handle"))
                .stdout(output)
                .status()
                .await
                .unwrap_or_else(|e| panic!("cannot run pg_ctl: {e}"));
            if !status.success() && port_retries > 0 {
                let log = std::fs::read_to_string(&self.log).unwrap_or_default();
                let latest = log.get(log_offset as usize..).unwrap_or_default();
                // PostgreSQL cannot inherit our listener. Cover the small release/exec
                // gap without retrying arbitrary configuration or recovery failures.
                if port_collision(latest) {
                    self.running = false;
                    let (port, reservation) = reserve_port();
                    self.port = port;
                    self.port_reservation = Some(reservation);
                    port_retries -= 1;
                    continue;
                }
            }
            assert!(
                status.success(),
                "pg_ctl start of {} failed ({}, startup wait limit {START_TIMEOUT:?}):\n{}\n{}",
                self.name,
                status,
                std::fs::read_to_string(diagnostics).unwrap_or_default(),
                self.log_tail()
            );
            return;
        }
    }

    /// How far this server's WAL reaches (received or replayed, whichever is further), in
    /// bytes from the start of WAL.
    pub async fn wal_reached(&self) -> i64 {
        let row = self
            .connect("postgres")
            .await
            .query_one(
                "SELECT pg_wal_lsn_diff(GREATEST(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn()), '0/0')::bigint",
                &[],
            )
            .await
            .unwrap_or_else(|e| panic!("cannot read the WAL position of {}: {}", self.name, describe(&e)));
        row.get::<_, Option<i64>>(0).unwrap_or(0)
    }

    async fn stop(&mut self) {
        if self.running {
            self.pg_ctl(&["stop", "-m", "immediate", "-w"]).await;
            self.running = false;
            // Reserve without listening: callers must still see a stopped server as unavailable.
            // If another process won the shutdown/bind race, start chooses a fresh port.
            match bind_port(self.port) {
                Ok(reservation) => self.port_reservation = Some(reservation),
                Err(error) => {
                    self.port_reservation = None;
                    eprintln!(
                        "rtk-testkit: could not reserve stopped PostgreSQL node {} port {}: {error}; restart may choose a fresh port",
                        self.name, self.port
                    );
                }
            }
        }
    }

    async fn pg_ctl(&self, args: &[&str]) {
        run(
            Command::new(&self.pg_ctl)
                .args(args)
                .arg("-D")
                .arg(&self.data),
            &format!("pg_ctl {} ({})", args.join(" "), self.name),
        )
        .await;
    }

    fn log_tail(&self) -> String {
        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        let tail = lines[lines.len().saturating_sub(30)..].join("\n");
        format!("--- {} log ({}) ---\n{tail}", self.name, self.log.display())
    }
}

fn port_collision(startup: &str) -> bool {
    // PostgreSQL emits this hint only for EADDRINUSE. initdb uses --no-locale,
    // but the OS-specific socket error text can still vary.
    startup.contains("could not bind IPv4 address")
        && startup.contains("Is another postmaster already running on port ")
        && startup.contains("could not create any TCP/IP sockets")
}

#[test]
fn only_retry_a_fatal_bind_collision() {
    let fatal = "FATAL:  could not create any TCP/IP sockets";
    let bind = "LOG:  could not bind IPv4 address \"127.0.0.1\": ";
    let hint = "HINT:  Is another postmaster already running on port 59167?";
    for reason in [
        "Address already in use",
        "Only one usage of each socket address (protocol/network address/port) is normally permitted.",
    ] {
        assert!(port_collision(&format!(
            "{bind}{reason}\r\n{hint}\r\n{fatal}"
        )));
        assert!(!port_collision(&format!("{bind}{reason}\n{hint}")));
    }
    assert!(!port_collision(&format!(
        "{bind}Permission denied\n{fatal}"
    )));
}

fn bind_port(port: u16) -> std::io::Result<TcpSocket> {
    let socket = TcpSocket::new_v4()?;
    socket.set_reuseaddr(false)?;
    socket.bind(SocketAddr::from(([127, 0, 0, 1], port)))?;
    Ok(socket)
}

fn reserve_port() -> (u16, TcpSocket) {
    let socket = bind_port(0).expect("reserve a PostgreSQL loopback port");
    let port = socket.local_addr().expect("reserved address").port();
    (port, socket)
}

impl Drop for PgNode {
    fn drop(&mut self) {
        if self.running {
            // Best effort: the directory is removed next either way.
            let _ = std::process::Command::new(&self.pg_ctl)
                .args(["stop", "-m", "immediate", "-w", "-D"])
                .arg(&self.data)
                .output();
        }
    }
}

/// Paths of the PostgreSQL programs the testkit runs.
struct PgBins {
    initdb: PathBuf,
    pg_ctl: PathBuf,
    pg_basebackup: PathBuf,
}

impl PgBins {
    fn locate() -> Result<Self, Skip> {
        match Self::find() {
            Ok(bins) => Ok(bins),
            Err(problem) if std::env::var(SKIP_ENV).as_deref() == Ok("1") => Err(Skip {
                reason: format!("{problem} ({SKIP_ENV}=1)"),
            }),
            Err(problem) => panic!(
                "{problem}. PostgreSQL {MIN_MAJOR} or later is required: put its bin directory on \
                 PATH or in {BIN_ENV}, or set {SKIP_ENV}=1 to skip PostgreSQL tests (`cargo xtask \
                 ci` then reports the backend as unproven in this build)."
            ),
        }
    }

    fn find() -> Result<Self, String> {
        let (dirs, origin): (Vec<PathBuf>, String) = match std::env::var_os(BIN_ENV) {
            Some(dir) => (vec![dir.into()], BIN_ENV.to_owned()),
            None => (
                std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect(),
                "PATH".to_owned(),
            ),
        };
        let find = |tool: &str| {
            dirs.iter()
                .map(|dir| dir.join(format!("{tool}{}", std::env::consts::EXE_SUFFIX)))
                .find(|path| path.is_file())
                .ok_or_else(|| format!("PostgreSQL program `{tool}` not found in {origin}"))
        };
        let bins = Self {
            initdb: find("initdb")?,
            pg_ctl: find("pg_ctl")?,
            pg_basebackup: find("pg_basebackup")?,
        };
        let output = std::process::Command::new(&bins.pg_ctl)
            .arg("--version")
            .output()
            .map_err(|e| format!("cannot run {}: {e}", bins.pg_ctl.display()))?;
        let version = String::from_utf8_lossy(&output.stdout);
        match major_version(&version) {
            Some(major) if major >= MIN_MAJOR => Ok(bins),
            Some(major) => Err(format!(
                "{} is PostgreSQL {major}, older than {MIN_MAJOR}",
                bins.pg_ctl.display()
            )),
            None => Err(format!(
                "cannot read the PostgreSQL version from `{}`",
                version.trim()
            )),
        }
    }
}

/// `pg_ctl (PostgreSQL) 18.0` → 18.
fn major_version(version: &str) -> Option<u32> {
    let number = version.split(')').nth(1)?.trim();
    number
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

fn scratch_dir() -> TempDir {
    tempfile::Builder::new()
        .prefix("rtk-pg-")
        .tempdir()
        .unwrap_or_else(|e| panic!("cannot create a PostgreSQL scratch directory: {e}"))
}

fn append(path: &Path, text: &str) {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .unwrap_or_else(|e| panic!("cannot append to {}: {e}", path.display()));
}

async fn run(command: &mut Command, what: &str) {
    let output = command
        .output()
        .await
        .unwrap_or_else(|e| panic!("cannot run {what}: {e}"));
    assert!(
        output.status.success(),
        "{what} failed ({}):\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A PostgreSQL error with the server's message (its `Display` says only "db error").
fn describe(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(db) => format!("{}: {}", db.severity(), db.message()),
        None => e.to_string(),
    }
}
