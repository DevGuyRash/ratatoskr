//! The custodian's state store: sealed records, the anchored head with its fencing token, the
//! bootstrap V's state and the wrapped key seeds. SQLite by default; PostgreSQL behind the
//! `postgres` feature. Every commit is one database transaction that compare-and-sets the head
//! on its sequence and fencing token (§7.11 custodian fencing: "delivery/commit proceeds only if
//! head token equals presented token").
use crate::error::{Error, Result};
use rtk_env::log::{Step, note};
use rtk_secrets::epoch::AnchoredHead;
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The anchored head row: the rtk-secrets anchor plus the key-store counter binding that
/// detects a database restored behind the key file (§4.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HeadRecord {
    pub anchored: AnchoredHead,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificate: crate::verifier::Certificate,
    pub counter: u64,
    /// Last signed epoch step, for a member that missed the boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<rtk_proto::Signed<crate::verifier::AuthorizeRequest>>,
    /// Reserve this exact head for a verifier barrier before any freeze vote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handover: Option<[u8; 32]>,
    /// Authenticated intent only. The anchored head and live records are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<serde_bytes::ByteBuf>,
}

/// What a custodian reads back at start or takeover.
pub(crate) struct Loaded {
    pub head: Option<HeadRecord>,
    pub records: Vec<(String, Vec<u8>)>,
    pub verifier: Option<Vec<u8>>,
    pub seeds: Option<Vec<u8>>,
}

/// One commit: the head it must find, the head it writes, and the record changes.
#[derive(Serialize, Deserialize)]
pub(crate) struct Write {
    pub expected: Option<HeadRecord>,
    pub head: HeadRecord,
    pub puts: Vec<(String, serde_bytes::ByteBuf)>,
    pub deletes: Vec<String>,
    #[serde(with = "serde_bytes")]
    pub verifier: Vec<u8>,
    pub seeds: Option<Vec<u8>>,
}

impl Write {
    /// Compare the complete predecessor, including its reservation. A helper
    /// may already have finished our intent. Never run that decision again.
    pub fn check(&self, current: Option<HeadRecord>) -> Result<()> {
        if current == self.expected {
            return Ok(());
        }
        if let Some((current, expected)) = current.as_ref().zip(self.expected.as_ref())
            && current.anchored.fencing == expected.anchored.fencing
        {
            return Err(if expected.pending.is_some() {
                Error::unknown("another custodian may have finished the prepared write")
            } else {
                Error::new(Outcome::Overloaded, HEAD_MOVED)
            });
        }
        Err(Error::new(Outcome::Fenced, "anchored head superseded"))
    }
}

/// Where the custodian keeps its state.
#[derive(Clone)]
pub enum StoreConfig {
    /// A SQLite database file (WAL, `synchronous=FULL`).
    Sqlite(PathBuf),
    /// A PostgreSQL pool (READ COMMITTED with `SELECT … FOR UPDATE` on the head).
    #[cfg(feature = "postgres")]
    Postgres(deadpool_postgres::Pool),
}

#[derive(Clone)]
pub(crate) enum Store {
    Sqlite(Arc<Mutex<rusqlite::Connection>>),
    #[cfg(feature = "postgres")]
    Postgres(deadpool_postgres::Pool, Arc<tokio::sync::Notify>),
}

fn store_error(reason: &'static str) -> impl Fn(rusqlite::Error) -> Error {
    move |e| {
        note!(
            Error,
            Step::Storage,
            "custodian store operation failed",
            code = e.sqlite_error().map_or(0, |e| e.extended_code.get())
        );
        Error::new(Outcome::Failed, reason)
    }
}

pub(crate) const HEAD_MOVED: &str = "anchored head moved";

const SQLITE_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS custodian_records (key TEXT PRIMARY KEY, sealed BLOB NOT NULL) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS custodian_head (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        sequence INTEGER NOT NULL,
        fencing INTEGER NOT NULL,
        head BLOB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS custodian_verifier (id INTEGER PRIMARY KEY CHECK (id = 1), state BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS custodian_seeds (id INTEGER PRIMARY KEY CHECK (id = 1), wrapped BLOB NOT NULL);
";

impl Store {
    pub(crate) async fn open(config: StoreConfig) -> Result<Self> {
        match config {
            StoreConfig::Sqlite(path) => {
                let conn = tokio::task::spawn_blocking(move || open_sqlite(&path))
                    .await
                    .map_err(|_| Error::failed("store task"))??;
                Ok(Self::Sqlite(Arc::new(Mutex::new(conn))))
            }
            #[cfg(feature = "postgres")]
            StoreConfig::Postgres(pool) => {
                crate::store_pg::migrate(&pool).await?;
                Ok(Self::Postgres(pool, Default::default()))
            }
        }
    }

    /// Probe only the anchor. Full record verification is needed only when it changes.
    pub(crate) async fn head(
        &self,
        #[cfg_attr(not(feature = "postgres"), allow(unused_variables))] lock: bool,
    ) -> Result<Option<HeadRecord>> {
        match self {
            Self::Sqlite(conn) => {
                let conn = conn.clone();
                tokio::task::spawn_blocking(move || {
                    let conn = conn
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    rtk_env::failpoint!("custodian.store.before_head")?;
                    optional_blob(&conn, "SELECT head FROM custodian_head WHERE id = 1")?
                        .map(|bytes| rtk_codec::from_slice(&bytes).map_err(Error::unreadable))
                        .transpose()
                })
                .await
                .map_err(|_| Error::failed("store task"))?
            }
            #[cfg(feature = "postgres")]
            Self::Postgres(pool, _) => crate::store_pg::head(pool, lock).await,
        }
    }

    pub(crate) async fn load(&self) -> Result<Loaded> {
        match self {
            Self::Sqlite(conn) => {
                let conn = conn.clone();
                tokio::task::spawn_blocking(move || {
                    let conn = conn
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    load_sqlite(&conn)
                })
                .await
                .map_err(|_| Error::failed("store task"))?
            }
            #[cfg(feature = "postgres")]
            Self::Postgres(pool, progress) => crate::store_pg::load(pool, progress).await,
        }
    }

    /// One atomic commit. A changed fence is `Fenced`; a same-fence head race is
    /// retryable contention. Neither writes anything. The driver reruns its decision.
    pub(crate) async fn commit(&self, write: Write) -> Result<()> {
        rtk_env::failpoint!("custodian.store.before_commit")?;
        match self {
            Self::Sqlite(conn) => {
                let conn = conn.clone();
                tokio::task::spawn_blocking(move || {
                    let mut conn = conn
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    commit_sqlite(&mut conn, write)
                })
                .await
                .map_err(|_| Error::failed("store task"))??;
            }
            #[cfg(feature = "postgres")]
            Self::Postgres(pool, _) => crate::store_pg::commit(pool, write).await?,
        }
        rtk_env::failpoint!("custodian.store.after_commit")?;
        Ok(())
    }
}

fn open_sqlite(path: &Path) -> Result<rusqlite::Connection> {
    let conn = rusqlite::Connection::open(path).map_err(store_error("open custodian store"))?;
    conn.pragma_update(None, "journal_mode", "WAL")
        .map_err(store_error("custodian store journal mode"))?;
    conn.pragma_update(None, "synchronous", "FULL")
        .map_err(store_error("custodian store synchronous"))?;
    // No file beside the store's own three, which stay open: a process in capability mode opens none.
    conn.pragma_update(None, "temp_store", "MEMORY")
        .map_err(store_error("custodian store temporary files"))?;
    // On macOS a plain fsync leaves the drive's own cache unwritten.
    conn.pragma_update(None, "fullfsync", true)
        .map_err(store_error("custodian store full sync"))?;
    conn.busy_timeout(std::time::Duration::from_secs(10))
        .map_err(store_error("custodian store busy timeout"))?;
    conn.execute_batch(SQLITE_SCHEMA)
        .map_err(store_error("custodian store schema"))?;
    Ok(conn)
}

fn load_sqlite(conn: &rusqlite::Connection) -> Result<Loaded> {
    // One WAL snapshot, including commits made by other connections/processes.
    let snapshot = conn
        .unchecked_transaction()
        .map_err(store_error("begin custodian read"))?;
    let conn = &snapshot;
    let head: Option<Vec<u8>> = conn
        .query_row("SELECT head FROM custodian_head WHERE id = 1", [], |r| {
            r.get(0)
        })
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            e => Err(e),
        })
        .map_err(store_error("read custodian head"))?;
    let head = head
        .map(|bytes| rtk_codec::from_slice::<HeadRecord>(&bytes))
        .transpose()
        .map_err(Error::unreadable)?;
    let mut stmt = conn
        .prepare("SELECT key, sealed FROM custodian_records ORDER BY key")
        .map_err(store_error("read custodian records"))?;
    let records = stmt
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })
        .map_err(store_error("read custodian records"))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(store_error("read custodian records"))?;
    let verifier = optional_blob(conn, "SELECT state FROM custodian_verifier WHERE id = 1")?;
    let seeds = optional_blob(conn, "SELECT wrapped FROM custodian_seeds WHERE id = 1")?;
    drop(stmt);
    snapshot
        .commit()
        .map_err(store_error("finish custodian read"))?;
    Ok(Loaded {
        head,
        records,
        verifier,
        seeds,
    })
}

fn optional_blob(conn: &rusqlite::Connection, sql: &str) -> Result<Option<Vec<u8>>> {
    conn.query_row(sql, [], |r| r.get::<_, Vec<u8>>(0))
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            e => Err(e),
        })
        .map_err(store_error("read custodian store"))
}

fn commit_sqlite(conn: &mut rusqlite::Connection, write: Write) -> Result<()> {
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(store_error("begin custodian commit"))?;
    let current = optional_blob(&tx, "SELECT head FROM custodian_head WHERE id = 1")?
        .map(|bytes| rtk_codec::from_slice(&bytes).map_err(Error::unreadable))
        .transpose()?;
    write.check(current)?;
    let head = rtk_codec::to_vec(&write.head)?;
    tx.execute(
        "INSERT INTO custodian_head (id, sequence, fencing, head) VALUES (1, ?1, ?2, ?3)
         ON CONFLICT (id) DO UPDATE SET sequence = excluded.sequence, fencing = excluded.fencing, head = excluded.head",
        rusqlite::params![
            write.head.anchored.sequence.0 as i64,
            write.head.anchored.fencing as i64,
            head
        ],
    )
    .map_err(store_error("write custodian head"))?;
    if write.head.pending.is_some() {
        return tx.commit().map_err(store_error("prepare custodian state"));
    }
    for (key, sealed) in &write.puts {
        tx.execute(
            "INSERT INTO custodian_records (key, sealed) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET sealed = excluded.sealed",
            rusqlite::params![key, sealed.as_slice()],
        )
        .map_err(store_error("write custodian record"))?;
    }
    for key in &write.deletes {
        tx.execute("DELETE FROM custodian_records WHERE key = ?1", [key])
            .map_err(store_error("delete custodian record"))?;
    }
    tx.execute(
        "INSERT INTO custodian_verifier (id, state) VALUES (1, ?1)
         ON CONFLICT (id) DO UPDATE SET state = excluded.state",
        [&write.verifier],
    )
    .map_err(store_error("write verifier state"))?;
    if let Some(seeds) = &write.seeds {
        tx.execute(
            "INSERT INTO custodian_seeds (id, wrapped) VALUES (1, ?1)
             ON CONFLICT (id) DO UPDATE SET wrapped = excluded.wrapped",
            [seeds],
        )
        .map_err(store_error("write custodian seeds"))?;
    }
    tx.commit().map_err(store_error("commit custodian state"))
}
