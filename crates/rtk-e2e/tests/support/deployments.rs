//! Replacements of every kind that a server can be (PRD §18.4, §19): a cluster with either
//! coordinator, journals in an object store, journal heads that witnesses sign, a personal server.
//! Each one takes a direct conversation over with the stores of the lost server.
use super::succession::{approve, done, receives, returning_config, send_once, until, up};
use super::{
    common::{self, Backend, Env},
    direct, journals, provisioned,
    support::{Daemon, Process, binary},
};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

/// The store that holds the journals of a server, for as long as it is needed.
pub struct Objects {
    pub store: rtk_testkit::s3::FakeStore,
    _serving: tokio::task::JoinHandle<()>,
}

/// Put the journals that `config` names into an object store of their own.
pub async fn objects(env: &Env, state: &Path, config: &Path, more: &str) -> Objects {
    common::broker_directory(state);
    let secret = journals::credentials(state);
    let (endpoint, store, serving) =
        rtk_testkit::s3::serve_s3(&env.ca, rtk_testkit::s3::Authentication::SigV4(secret)).await;
    journals::configure(
        config,
        &format!("{}{more}", journals::object_store(&endpoint)),
    );
    Objects {
        store,
        _serving: serving,
    }
}

/// Add a line to the `[state]` table.
pub fn state(config: &Path, line: &str) {
    edit(config, "[state]\n", &format!("[state]\n{line}"));
}

pub fn append(config: &Path, text: &str) {
    let old = fs::read_to_string(config).unwrap();
    fs::write(config, format!("{old}\n{text}")).unwrap();
}

fn edit(config: &Path, from: &str, to: &str) {
    let old = fs::read_to_string(config).unwrap();
    assert!(old.contains(from), "{from} in {old}");
    fs::write(config, old.replacen(from, to, 1)).unwrap();
}

pub fn postgres_lease(env: &Env) -> String {
    let pg = env.pg.as_ref().unwrap();
    format!(
        "[lease]\ncoordinator = \"postgres\"\nconninfo = \"{}\"\nca = \"ca.pem\"\nttl_ms = 6000\n",
        pg.conninfo(&pg.leases)
    )
}

/// Let two witnesses sign the journal heads of the server whose seed lies in `keys`. Returns the
/// file it retains them in.
pub async fn witness(
    env: &Env,
    keys: &Path,
    config: &Path,
    name: &str,
) -> (PathBuf, journals::Witnesses) {
    let seed: [u8; 32] = fs::read(keys.join("broker.seed"))
        .unwrap()
        .try_into()
        .unwrap();
    let dir = env.path(name);
    fs::create_dir_all(&dir).unwrap();
    let heads = dir.join("heads.rce");
    let (witnessing, running) =
        journals::witnesses(env, &format!("small.example/{name}"), &seed, &heads).await;
    let file = dir.join("witnessing.json");
    fs::write(&file, serde_json::to_vec(&witnessing).unwrap()).unwrap();
    // A successor has the table already, for the former server's heads.
    let line = format!("[journal]\nwitnessing = \"{}\"\n", file.display());
    if fs::read_to_string(config).unwrap().contains("[journal]\n") {
        edit(config, "[journal]\n", &line);
    } else {
        edit(
            config,
            "[journal.authority]",
            &format!("{line}[journal.authority]"),
        );
    }
    (heads, running)
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Objects,
    Personal,
    Witnessed,
    PostgresCluster,
    RaftCluster,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn object_store_journals_outlive_the_server_that_began_them() {
    moves(Backend::Sqlite, Kind::Objects).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_personal_server_goes_on_from_a_personal_one() {
    moves(Backend::Sqlite, Kind::Personal).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_witnesses_saw_has_to_be_there_at_the_move() {
    moves(Backend::Sqlite, Kind::Witnessed).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_appointed_cluster_serves_on_when_its_leader_stops() {
    moves(Backend::Postgres, Kind::PostgresCluster).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_appointed_cluster_agrees_by_its_own_majority() {
    moves(Backend::Sqlite, Kind::RaftCluster).await;
}

async fn stop(mut process: Process) {
    process.signal(nix::sys::signal::Signal::SIGTERM);
    assert!(process.wait().await.success());
}

async fn start(env: &Env, config: &Path) -> Process {
    let (process, _, mode) = Process::broker(config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    process
}

/// Start a node that may have to stand by, without waiting for it to serve.
async fn node(env: &Env, config: &Path) -> Process {
    let mut command = rtk_testkit::crash_command(binary("rtk-broker", "rtk-broker").await);
    command.arg(config).env_clear();
    Process::spawn(command, &env.path("captures"), "broker")
}

fn serves(process: &Process) -> bool {
    String::from_utf8_lossy(&process.stdout()).contains("rtk-broker listening on ")
}

async fn moves(backend: Backend, kind: Kind) {
    let env = Env::new(backend).await.unwrap();
    let (people, old, remote) = provisioned::direct_pair(&env).await;
    let [mut a, mut b]: [Daemon; 2] = people.try_into().unwrap_or_else(|_| panic!("two people"));
    let ka = provisioned::device_key(&mut a).await;
    let kb = provisioned::device_key(&mut b).await;
    let (alice, bob) = (up(&a, &remote).await, up(&b, &remote).await);

    // The former server becomes what the test needs it to have been.
    let dir = env.path("provisioned-broker");
    let address = remote
        .strip_prefix("wss://")
        .unwrap()
        .strip_suffix("/v1/ws")
        .unwrap();
    stop(old).await;
    let mut original = dir.join("returning.toml");
    fs::write(&original, returning_config(&dir, address)).unwrap();
    let mut store = None;
    let mut seen = None;
    match kind {
        Kind::Objects => {
            let moved = dir.join("objects.toml");
            fs::copy(&original, &moved).unwrap();
            store = Some(objects(&env, &dir, &moved, "").await);
            let done = tokio::process::Command::new(binary("rtk-broker", "rtk-broker").await)
                .arg("--move-journals")
                .args([&moved, &original])
                .output()
                .await
                .unwrap();
            let said = String::from_utf8_lossy(&done.stderr).into_owned();
            assert!(done.status.success(), "{said}");
            original = moved;
        }
        Kind::Personal => state(&original, "embedded = true\n"),
        Kind::Witnessed => seen = Some(witness(&env, &dir, &original, "former").await),
        Kind::PostgresCluster | Kind::RaftCluster => {}
    }
    let mut old = start(&env, &original).await;
    let chat = direct(&a, &b, &alice, &bob, &kb).await;
    let name = chat["space"].as_str().unwrap();
    let space: rtk_types::SpaceId = name.parse().unwrap();

    let config = dir.join("replacement.toml");
    fs::write(
        &config,
        fs::read_to_string(&original)
            .unwrap()
            .replace("Example Operator", "Replacement Operator")
            .lines()
            .filter(|line| !line.starts_with("witnessing = "))
            .map(|line| format!("{line}\n"))
            .collect::<String>(),
    )
    .unwrap();
    state(&config, "successor = 2\n");
    let text = config.to_str().unwrap();
    let prepare = ["operator", "succession", "--config", text];
    let id = a.cli(&prepare, None).await.1["broker"].clone();
    let id = id.as_str().unwrap();
    let list = ["space", "successors", name];
    until("the peer joined", async || {
        b.cli(&list, None).await.1["reply"]["result"]["space"] == name
    })
    .await;
    done(&a, &["space", "successors", name, "--name", id]).await;
    until("the peer holds the plan", async || {
        b.cli(&list, None).await.1["reply"]["result"]["successors"][0]["broker"] == id
    })
    .await;
    send_once(&a, name, "before the loss").await;
    receives(&b, "before the loss").await;
    if let Some((heads, _)) = &seen {
        // The log lies beside the retained heads now, and the witnesses have to have seen it.
        let signed = heads.with_extension("audit.rce");
        until("the witnesses sign the audit log", async || {
            signed.exists()
                && rtk_codec::from_slice::<Vec<rtk_kt::WitnessedJournalHead>>(
                    &fs::read(&signed).unwrap(),
                )
                .is_ok_and(|all| {
                    all.iter()
                        .any(|head| head.journal_head.scope == rtk_proto::Scope::Space(space))
                })
        })
        .await;
        edit(
            &config,
            "[journal]\n",
            &format!("[journal]\nwitnessed_heads = \"{}\"\n", heads.display()),
        );
    } else {
        super::succession::wait_for_audit(&dir, space).await;
    }
    old.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!old.wait().await.success());
    drop(old);
    if matches!(kind, Kind::PostgresCluster) {
        append(&config, &postgres_lease(&env));
    }

    let inspect = [&prepare[..], &["--space", name]].concat();
    if let Some((heads, _)) = &seen {
        // The log from before the witnesses still lies in the state directory. It ends too early.
        let log = heads.with_extension("audit.db");
        let away = heads.with_extension("away");
        fs::rename(&log, &away).unwrap();
        let (_, refused) = a.cli(&inspect, None).await;
        assert!(refused["offer"].is_null(), "{refused}");
        assert!(refused.to_string().contains("audit.db"), "{refused}");
        fs::rename(&away, &log).unwrap();
    }
    if store.is_some() {
        // No new key may take the place of the one that the objects carry.
        let (seed, away) = (dir.join("broker.seed"), env.path("seed.away"));
        fs::rename(&seed, &away).unwrap();
        let (_, refused) = a.cli(&inspect, None).await;
        assert!(refused.to_string().contains("former_seed"), "{refused}");
        assert!(!seed.exists(), "no new seed is made");
        fs::rename(&away, &seed).unwrap();
    }
    let (_, offer) = a.cli(&inspect, None).await;
    assert_eq!(offer["broker"], id, "{offer}");
    let file = env.path("offer.json");
    fs::write(&file, serde_json::to_vec(&offer).unwrap()).unwrap();
    let file = file.to_str().unwrap();
    let mut install = prepare.map(str::to_owned).to_vec();
    for (person, key, device) in [(&a, &ka, alice.device), (&b, &kb, bob.device)] {
        let vote: Value = approve(person, key, device, name, file, &offer).await;
        let path = env.path(&format!("vote-{device}.json").replace(':', "-"));
        fs::write(&path, serde_json::to_vec(&vote).unwrap()).unwrap();
        install.extend(["--vote".to_owned(), path.to_str().unwrap().to_owned()]);
    }
    let install: Vec<_> = install.iter().map(String::as_str).collect();
    let (_, installed) = a.cli(&install, None).await;
    assert_eq!(installed["installed"], true, "{installed}");

    // The replacement is witnessed as well, by a log of its own.
    let witnessed = if seen.is_some() {
        Some(witness(&env, &dir.join("sequencer-2"), &config, "successor").await)
    } else {
        None
    };
    let goes_on = async |said: &str| {
        for person in [&a, &b] {
            until("everybody follows the new server", async || {
                person.cli(&list, None).await.1["reply"]["result"]["current"] == id
            })
            .await;
        }
        send_once(&a, name, said).await;
        receives(&b, said).await;
        send_once(&b, name, &format!("{said}, and back")).await;
        receives(&a, &format!("{said}, and back")).await;
    };
    match kind {
        Kind::PostgresCluster => {
            postgres_cluster(&env, [&a, &b], name, &dir, &config, goes_on).await
        }
        Kind::RaftCluster => raft_cluster(&env, &a, &dir, &config, goes_on).await,
        Kind::Objects | Kind::Personal | Kind::Witnessed => {
            let new = start(&env, &config).await;
            goes_on("on the new server").await;
            if let Some((heads, _)) = &witnessed {
                until("the new witnesses sign", async || heads.exists()).await;
                assert!(heads.with_extension("audit.db").exists());
            }
            stop(new).await;
            let _new = start(&env, &config).await;
            goes_on("after a restart").await;
        }
    }
}

/// The configuration and the directory of a further node, which shares the volume of the first.
async fn further(env: &Env, a: &Daemon, first: &Path, config: &Path, n: usize) -> PathBuf {
    let dir = env.path(&format!("node-{n}"));
    common::broker_directory(&dir);
    for entry in fs::read_dir(first).unwrap() {
        let path = entry.unwrap().path();
        let kind = path.extension().and_then(|kind| kind.to_str());
        if matches!(kind, Some("pem")) || path.file_name().unwrap().to_str().unwrap() == "org.rce" {
            common::private_file(
                &dir.join(path.file_name().unwrap()),
                &fs::read(&path).unwrap(),
            );
        }
    }
    for entry in fs::read_dir(first).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name.starts_with("org-") {
            fs::copy(&path, dir.join(name)).unwrap();
        }
    }
    let own = dir.join("broker.toml");
    fs::write(
        &own,
        fs::read_to_string(config).unwrap().replace(
            &format!("dir = \"{}\"", first.display()),
            &format!("dir = \"{}\"", dir.display()),
        ),
    )
    .unwrap();
    let args = [
        "operator",
        "add-node",
        "--config",
        own.to_str().unwrap(),
        "--from",
        first.to_str().unwrap(),
    ];
    // Twice, as after an answer that got lost.
    for _ in 0..2 {
        let (status, made) = a.cli(&args, None).await;
        assert!(status.success(), "{made}");
    }
    own
}

/// A node without the volume refuses to start, instead of withholding every attachment.
async fn needs_the_volume(first: &Path, config: &Path) {
    let (_, said) = common::Process::refused(config).await;
    assert!(said.contains("share the attachments"), "{said}");
    let blobs = first.join("blobs");
    fs::create_dir_all(&blobs).unwrap();
    std::os::unix::fs::symlink(&blobs, config.parent().unwrap().join("blobs")).unwrap();
}

async fn postgres_cluster(
    env: &Env,
    [a, b]: [&Daemon; 2],
    space: &str,
    dir: &Path,
    config: &Path,
    goes_on: impl AsyncFn(&str),
) {
    let second = further(env, a, dir, config, 2).await;
    needs_the_volume(dir, &second).await;
    let first = start(env, config).await;
    goes_on("the first node serves").await;
    let other = node(env, &second).await;
    // Longer than two lifetimes of the lease: the node that leads keeps it.
    tokio::time::sleep(Duration::from_secs(13)).await;
    assert!(!serves(&other), "two nodes serve at once");
    goes_on("another node stands by").await;
    first.signal(nix::sys::signal::Signal::SIGKILL);
    drop(first);
    until("the other node takes the lead", async || serves(&other)).await;
    goes_on("the second node serves").await;
    stop(other).await;

    // The nodes change their key together, the first one and then the other from it (§7.6).
    let rtkd = binary("rtkd", "rtkd").await;
    let given = dir.join("sequencer-2/broker.seed");
    for (config, seed) in [(config, None), (second.as_path(), Some(&given))] {
        let mut command = tokio::process::Command::new(&rtkd);
        command.args(["server", "rotate-node-keys", "--config"]);
        command.arg(config);
        if let Some(seed) = seed {
            command.arg("--cluster-seed").arg(seed);
        }
        let done = command.output().await.unwrap();
        let said = String::from_utf8_lossy(&done.stderr).into_owned();
        assert!(done.status.success(), "{said}");
    }
    let key = |state: &Path| {
        rtk_broker::BrokerKeys::load(&state.join("sequencer-2"), rtk_broker::KT_KEY_NAME)
            .unwrap()
            .verifying_key()
    };
    assert_eq!(key(dir), key(second.parent().unwrap()));
    let other = start(env, &second).await;
    send_once(a, space, "the second node has the new key").await;
    receives(b, "the second node has the new key").await;
    stop(other).await;
    let _first = start(env, config).await;
    send_once(b, space, "the first node has the new key").await;
    receives(a, "the first node has the new key").await;
}

async fn raft_cluster(
    env: &Env,
    a: &Daemon,
    dir: &Path,
    config: &Path,
    goes_on: impl AsyncFn(&str),
) {
    let ca = common::peers::PeerCa::new();
    fs::create_dir_all(dir.join("blobs")).unwrap();
    let unknown = "00".repeat(32);
    let lease = |members: &[String]| {
        format!(
            "[lease]\ncoordinator = \"raft\"\npath = \"raft.db\"\nmembers = {members:?}\nttl_ms = 6000\n"
        )
    };
    let plain = fs::read_to_string(config).unwrap();
    append(config, &lease(std::slice::from_ref(&unknown)));
    let mut configs = vec![config.to_owned()];
    for n in [2, 3] {
        let other = further(env, a, dir, config, n).await;
        std::os::unix::fs::symlink(dir.join("blobs"), other.parent().unwrap().join("blobs"))
            .unwrap();
        configs.push(other);
    }
    // Every node says what the others have to list for it.
    let mut nodes = Vec::new();
    for (n, config) in configs.iter().enumerate() {
        let (_, said) = common::Process::refused(config).await;
        let words: Vec<_> = said
            .split(|c: char| !c.is_ascii_hexdigit())
            .filter(|word| word.len() == 64)
            .collect();
        let [member, key] = words[..] else {
            panic!("a member ID and a key: {said}");
        };
        let name = format!("node-{n}.peers.test");
        let certificate = ca.issue(&name);
        let state = config.parent().unwrap();
        fs::write(state.join("peer-cert.pem"), &certificate.cert_pem).unwrap();
        common::private_file(
            &state.join("peer-key.pem"),
            certificate.key_pem().as_bytes(),
        );
        fs::write(state.join("peer-ca.pem"), ca.root_pem()).unwrap();
        let port = rtk_testkit::free_port();
        nodes.push((member.to_owned(), key.to_owned(), name, port));
    }
    let members: Vec<_> = nodes.iter().map(|node| node.0.clone()).collect();
    let distinct: std::collections::BTreeSet<_> = members.iter().collect();
    assert_eq!(distinct.len(), 3, "each node has a name of its own");
    for (config, (own, _, _, port)) in configs.iter().zip(&nodes) {
        let state = config.parent().unwrap();
        let mut text = plain.replace(
            &format!("dir = \"{}\"", dir.display()),
            &format!("dir = \"{}\"", state.display()),
        );
        text.push_str(&format!(
            "\n{}[federation]\nlisten = \"127.0.0.1:{port}\"\ntls_cert = \"peer-cert.pem\"\ntls_key = \"peer-key.pem\"\n",
            lease(&members)
        ));
        for (member, key, name, port) in &nodes {
            if member != own {
                text.push_str(&format!(
                    "[[federation.peers]]\nkey = \"{key}\"\nname = \"{name}\"\naddress = \"127.0.0.1:{port}\"\nca = \"peer-ca.pem\"\norgs = []\n"
                ));
            }
        }
        fs::write(config, text).unwrap();
    }
    let mut running = Vec::new();
    for config in &configs {
        running.push(node(env, config).await);
    }
    until("one node leads", async || running.iter().any(serves)).await;
    goes_on("a majority chose the node that serves").await;
    assert_eq!(running.iter().filter(|node| serves(node)).count(), 1);
    let at = running.iter().position(serves).unwrap();
    let leader = running.remove(at);
    leader.signal(nix::sys::signal::Signal::SIGKILL);
    drop(leader);
    until("another node leads", async || running.iter().any(serves)).await;
    goes_on("the majority chose another one").await;
}
