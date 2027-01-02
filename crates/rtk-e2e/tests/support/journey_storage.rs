//! PRD §19, §21.3. Snapshot only the stopped broker. The two witnesses and the
//! object journal are separate from its primary and its state directory.
use super::*;
use std::{fs, path::PathBuf};
#[path = "object_journals.rs"]
mod objects;

const STATE: &str = "provisioned-broker";

pub struct Journals {
    config: String,
    endpoint: String,
    heads: PathBuf,
    store: rtk_testkit::s3::FakeStore,
    _witnesses: objects::Witnesses,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Journals {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Journals {
    pub fn configure(&self, path: &Path) {
        objects::configure(path, &self.config);
    }
    pub async fn start(env: &Env) -> Self {
        let state = env.path(STATE);
        common::broker_directory(&state);
        rtk_broker::BrokerKeys::load_or_create(&state, "rtk.broker.kt").unwrap();
        let seed = fs::read(state.join("broker.seed"))
            .unwrap()
            .try_into()
            .unwrap();
        let heads = env.path("heads.rce");
        let (witnessing, witnesses) =
            objects::witnesses(env, "small.example/journals", &seed, &heads).await;
        let path = env.path("witnessing.json");
        fs::write(&path, serde_json::to_vec(&witnessing).unwrap()).unwrap();
        let (endpoint, store, server) = rtk_testkit::s3::serve_s3(
            &env.ca,
            rtk_testkit::s3::Authentication::SigV4(objects::credentials(&state)),
        )
        .await;
        let config = format!(
            "[journal]\nwitnessing = {:?}\n{}",
            path,
            objects::object_store(&endpoint)
        );
        Self {
            config,
            endpoint,
            heads,
            store,
            _witnesses: witnesses,
            server,
        }
    }

    pub async fn wait_for_heads(&self, space: SpaceId, principal: PrincipalId, prior: u64) {
        until(
            "external witnesses have both the revocation and the later E3 evidence",
            || async {
                let Ok(bytes) = fs::read(&self.heads) else {
                    return false;
                };
                let heads: rtk_broker::WitnessedHeads = rtk_codec::from_slice(&bytes).unwrap();
                heads.authority.iter().any(|h| {
                    h.journal_head.scope == Scope::Principal(principal)
                        && h.journal_head.position == 1
                }) && heads.evidence.iter().any(|h| {
                    h.journal_head.scope == Scope::Space(space) && h.journal_head.position > prior
                })
            },
        )
        .await;
    }

    pub fn deleted_sequences(&self, space: SpaceId) -> Vec<u64> {
        let scope = rtk_codec::to_vec(&Scope::Space(space)).unwrap();
        let prefix = format!(
            "/bucket/journals/authority/{}/",
            data_encoding::HEXLOWER.encode(&scope)
        );
        // As in object_journal, the object starts with a 32-byte code.
        // RCE orders the authority record's event last, after its data.
        let tag = rtk_codec::to_vec("deletion-claim").unwrap();
        let mut deleted = Vec::new();
        for (name, (sealed, _)) in self.store.objects.lock().unwrap().iter() {
            // Only direct POSITION-HASH objects are journal entries.
            // The beside/ subtree also uses hyphens for its burn proofs.
            if !name
                .strip_prefix(&prefix)
                .is_some_and(|entry| !entry.contains('/') && entry.contains('-'))
            {
                continue;
            }
            let entry: rtk_proto::JournalEntry = rtk_codec::from_slice(&sealed[32..]).unwrap();
            let body = entry.body();
            if let Some(start) = body.windows(tag.len()).position(|bytes| bytes == tag) {
                let rtk_proto::AuthorityEvent::DeletionClaim { receipt, .. } =
                    rtk_proto::AuthorityEvent::from_body(&body[start..]).unwrap()
                else {
                    unreachable!()
                };
                let rtk_proto::ReceiptSubject::Message(message) = receipt.statement.subject()
                else {
                    unreachable!()
                };
                deleted.push(message.seq.0);
            }
        }
        deleted
    }

    pub fn evidence(&self, space: SpaceId) -> Evidence {
        let scope = rtk_codec::to_vec(&Scope::Space(space)).unwrap();
        let prefix = format!(
            "/bucket/journals/evidence/{}/",
            data_encoding::HEXLOWER.encode(&scope)
        );
        let entries = self
            .store
            .objects
            .lock()
            .unwrap()
            .iter()
            .filter(|(name, _)| name.starts_with(&prefix))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        Evidence { prefix, entries }
    }

    pub fn replace_evidence(&self, earlier: Evidence) {
        let mut objects = self.store.objects.lock().unwrap();
        let count = objects.len();
        objects.retain(|name, _| !name.starts_with(&earlier.prefix));
        objects.extend(earlier.entries);
        assert_ne!(
            objects.len(),
            count,
            "the two evidence snapshots must be different"
        );
    }
}

pub struct Evidence {
    prefix: String,
    entries: std::collections::HashMap<String, (Vec<u8>, String)>,
}

impl Evidence {
    /// Every journal object as the store holds it.
    pub fn objects(&self) -> impl Iterator<Item = &[u8]> {
        self.entries.values().map(|(bytes, _)| bytes.as_slice())
    }
}

/// A second copy of the broker that an operator runs beside the first to tell somebody another
/// history. It has the same key, an older primary and journals of its own. The operator leaves out
/// the witnesses, who would refuse a second history.
pub struct Twin {
    pub address: SocketAddr,
    process: Option<Process>,
    server: tokio::task::JoinHandle<()>,
}
impl Drop for Twin {
    fn drop(&mut self) {
        drop(self.process.take());
        self.server.abort();
    }
}

impl Journals {
    /// Every journal as it is now.
    pub fn copy(&self) -> rtk_testkit::s3::FakeStore {
        let copy = rtk_testkit::s3::FakeStore::default();
        copy.copy_from(&self.store);
        copy
    }
    /// Serve `backup`, taken when the journals were as in `then`, under another address.
    pub async fn twin(&self, env: &Env, backup: &Path, then: rtk_testkit::s3::FakeStore) -> Twin {
        let credentials = fs::read_to_string(backup.join("object-store.credentials")).unwrap();
        let (_, secret) = credentials.trim().split_once('\n').unwrap();
        let (endpoint, store, server) = rtk_testkit::s3::serve_s3(
            &env.ca,
            rtk_testkit::s3::Authentication::SigV4(secret.to_owned()),
        )
        .await;
        store.copy_from(&then);
        let path = backup.join("broker.toml");
        let config = fs::read_to_string(&path).unwrap();
        let own = config
            .split_inclusive('\n')
            .filter(|line| !line.starts_with("witnessing = "))
            .map(|line| match line.starts_with("listen = ") {
                true => "listen = \"127.0.0.1:0\"\n",
                false => line,
            })
            .collect::<String>()
            .replace(&self.endpoint, &endpoint)
            .replace(env.path(STATE).to_str().unwrap(), backup.to_str().unwrap());
        assert!(!own.contains(&self.endpoint) && !own.contains(env.path(STATE).to_str().unwrap()));
        fs::write(&path, own).unwrap();
        let captures = env.path("twin-captures");
        let (process, address, mode) = Process::broker(&path, &captures, None, false).await;
        assert_eq!(mode, "Serving", "the copy serves like any server");
        Twin {
            address,
            process: Some(process),
            server,
        }
    }
}

/// The primary files are separate from the broker directory on both backends.
pub async fn backup(env: &Env, address: SocketAddr) -> PathBuf {
    let state = env.path(STATE);
    let path = state.join("broker.toml");
    let old = fs::read_to_string(&path).unwrap();
    assert!(old.contains("127.0.0.1:0"));
    // Enrollment updated the hosted KT log. Its original seed files are
    // first-boot inputs and cannot describe the newer device sets.
    let config: String = old
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("bootstrap_kt = "))
        .collect();
    let config = config.replace("127.0.0.1:0", &address.to_string());
    fs::write(&path, &config).unwrap();
    let backup = env.path("backup");
    objects::copy_directory(&state, &backup);
    let source = Stores::main(env).primary;
    let name = "before_dispatch";
    let saved = if let Some(pg) = &env.pg {
        pg.execute(
            "postgres",
            &format!("CREATE DATABASE {name} TEMPLATE {source}"),
        )
        .await;
        config.replace(&pg.conninfo(&source), &pg.conninfo(name))
    } else {
        let db = env.path(&source);
        let snapshot = env.path(name);
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute("VACUUM INTO ?1", [snapshot.to_str().unwrap()])
            .unwrap();
        config.replace(db.to_str().unwrap(), snapshot.to_str().unwrap())
    };
    assert_ne!(config, saved, "backup must point at the older primary");
    fs::write(backup.join("broker.toml"), saved).unwrap();
    backup
}

pub fn restore(env: &Env, backup: &Path) {
    let state = env.path(STATE);
    fs::remove_dir_all(&state).unwrap();
    objects::copy_directory(backup, &state);
}

/// The database's volume lost what it had acknowledged since the backup. The broker's own
/// directory is on another one and keeps everything, so the broker sees itself as the same server.
pub fn lose_writes(env: &Env, backup: &Path) {
    fs::copy(
        backup.join("broker.toml"),
        env.path(STATE).join("broker.toml"),
    )
    .unwrap();
}

pub async fn restart(
    env: &Env,
    address: SocketAddr,
    fault: Option<&str>,
    restore: bool,
    mode: &str,
) -> Process {
    let (process, bound, actual) = Process::broker(
        &env.path(STATE).join("broker.toml"),
        &env.path("captures"),
        fault,
        restore,
    )
    .await;
    assert_eq!(bound, address);
    assert_eq!(
        actual,
        mode,
        "broker restore={restore}, fault={fault:?}: {}",
        String::from_utf8_lossy(&process.stdout())
    );
    process
}
