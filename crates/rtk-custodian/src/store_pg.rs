//! The custodian state store on PostgreSQL (feature `postgres`). The same four tables as the
//! SQLite store; every commit is one READ COMMITTED transaction that locks the head row with
//! `SELECT … FOR UPDATE` and compare-and-sets its sequence and fencing token, so a custodian
//! fenced off by a takeover writes nothing. Loads read one REPEATABLE READ snapshot.
use crate::error::{Error, Result};
use crate::store::{HeadRecord, Loaded, Write};
use rtk_env::log::{Step, note};
use rtk_types::Outcome;
use std::time::Duration;
use tokio::time::timeout;

// The installed peer waits ten seconds for a call. Leave time to check the
// result of a COMMIT whose reply did not arrive.
const WAIT: Duration = Duration::from_secs(3);

pub(crate) async fn bounded<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    timeout(WAIT, work)
        .await
        .map_err(|_| Error::new(Outcome::Overloaded, "custodian database wait"))?
}

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS custodian_records (key TEXT PRIMARY KEY, sealed BYTEA NOT NULL);
    CREATE TABLE IF NOT EXISTS custodian_head (
        id SMALLINT PRIMARY KEY CHECK (id = 1),
        sequence BIGINT NOT NULL,
        fencing BIGINT NOT NULL,
        head BYTEA NOT NULL
    );
    CREATE TABLE IF NOT EXISTS custodian_verifier (id SMALLINT PRIMARY KEY CHECK (id = 1), state BYTEA NOT NULL);
    CREATE TABLE IF NOT EXISTS custodian_seeds (id SMALLINT PRIMARY KEY CHECK (id = 1), wrapped BYTEA NOT NULL);
    CREATE TABLE IF NOT EXISTS custodian_matrix_devices (
        device TEXT NOT NULL, kind TEXT NOT NULL, slot TEXT NOT NULL, sealed BYTEA NOT NULL,
        PRIMARY KEY (device, kind, slot)
    );
    CREATE TABLE IF NOT EXISTS custodian_matrix_owners (
        handle TEXT PRIMARY KEY, device TEXT NOT NULL, generation BIGINT NOT NULL, ended BOOLEAN NOT NULL
    );
";

/// Serializes concurrent schema creation by two custodian processes on one database.
const MIGRATION_LOCK: i64 = 0x7274_6b63_7573_7401;

pub(crate) fn pg(reason: &'static str) -> impl Fn(tokio_postgres::Error) -> Error {
    move |e| {
        note!(
            Error,
            Step::Storage,
            "custodian store operation failed",
            closed = e.is_closed(),
            refused_by_server = e.code().is_some(),
            conflict = e.code().is_some_and(|code| code.code().starts_with("40"))
        );
        Error::failed(reason)
    }
}

/// A pooled connection that holds an open transaction. Unless the transaction commits, the
/// connection is discarded, never returned to the pool mid-transaction (cancellation included).
pub(crate) struct Session(Option<deadpool_postgres::Client>);

impl Session {
    pub(crate) async fn begin(pool: &deadpool_postgres::Pool, isolation: &str) -> Result<Self> {
        let client = timeout(Duration::from_secs(2), pool.get())
            .await
            .map_err(|_| Error::new(Outcome::Overloaded, "custodian pool wait"))?
            .map_err(|_| Error::failed("custodian store pool"))?;
        let session = Self(Some(client));
        session
            .client()?
            .batch_execute(&format!("BEGIN ISOLATION LEVEL {isolation}; SET LOCAL lock_timeout = '1s'; SET LOCAL statement_timeout = '2s'"))
            .await
            .map_err(pg("begin custodian transaction"))?;
        Ok(session)
    }

    pub(crate) fn client(&self) -> Result<&deadpool_postgres::Client> {
        self.0
            .as_ref()
            .ok_or_else(|| Error::failed("custodian store session"))
    }

    pub(crate) async fn commit(mut self) -> Result<()> {
        self.client()?
            .batch_execute("COMMIT")
            .await
            .map_err(pg("commit custodian state"))?;
        // Only a committed session goes back to the pool.
        drop(self.0.take());
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(client) = self.0.take() {
            drop(deadpool_postgres::Client::take(client));
        }
    }
}

pub(crate) async fn migrate(pool: &deadpool_postgres::Pool) -> Result<()> {
    let session = Session::begin(pool, "READ COMMITTED").await?;
    session
        .client()?
        .execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
        .await
        .map_err(pg("lock custodian schema"))?;
    session
        .client()?
        .batch_execute(SCHEMA)
        .await
        .map_err(pg("custodian store schema"))?;
    session.commit().await
}

/// Replacing the whole store for a restored custody backup (§7.9, §7.11 "Backups"). The store
/// waits under other names, and each step is one transaction, so a crash leaves either the
/// original in place or all of it aside. The Matrix devices stay where they are: a backup holds
/// none, and an older state of one would use its ratchet twice.
const TABLES: [&str; 4] = [
    "custodian_records",
    "custodian_head",
    "custodian_verifier",
    "custodian_seeds",
];

/// Whether an original store waits aside. Taken under the schema lock.
async fn aside(client: &deadpool_postgres::Client) -> Result<bool> {
    client
        .execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
        .await
        .map_err(pg("lock custodian schema"))?;
    client
        .query_one(
            "SELECT to_regclass('custodian_head_before_restore') IS NOT NULL",
            &[],
        )
        .await
        .map(|row| row.get(0))
        .map_err(pg("find a custodian store set aside"))
}

async fn replace(pool: &deadpool_postgres::Pool, step: impl Fn(bool) -> String) -> Result<()> {
    let session = Session::begin(pool, "READ COMMITTED").await?;
    let client = session.client()?;
    let aside = aside(client).await?;
    client
        .batch_execute(&step(aside))
        .await
        .map_err(pg("replace the custodian store"))?;
    session.commit().await
}

fn drop_tables(suffix: &str) -> String {
    TABLES
        .map(|table| format!("DROP TABLE IF EXISTS {table}{suffix};"))
        .concat()
}

/// Make room for a restore. An original already aside stays the one kept, and what is in its
/// place is a restore that did not finish.
pub async fn set_aside(pool: &deadpool_postgres::Pool) -> Result<()> {
    replace(pool, |aside| {
        if aside {
            drop_tables("")
        } else {
            TABLES
                .map(|table| {
                    format!("ALTER TABLE IF EXISTS {table} RENAME TO {table}_before_restore;")
                })
                .concat()
        }
    })
    .await
}

/// Put an original store that is aside back, over whatever a restore left in its place.
pub async fn put_back(pool: &deadpool_postgres::Pool) -> Result<()> {
    replace(pool, |aside| {
        if !aside {
            return String::new();
        }
        drop_tables("")
            + &TABLES
                .map(|table| format!("ALTER TABLE {table}_before_restore RENAME TO {table};"))
                .concat()
    })
    .await
}

/// The restore succeeded: the original goes.
pub async fn discard_aside(pool: &deadpool_postgres::Pool) -> Result<()> {
    replace(pool, |_| drop_tables("_before_restore")).await
}

pub(crate) async fn head(pool: &deadpool_postgres::Pool, lock: bool) -> Result<Option<HeadRecord>> {
    bounded(read_head(pool, lock)).await
}

async fn read_head(pool: &deadpool_postgres::Pool, lock: bool) -> Result<Option<HeadRecord>> {
    let session = Session::begin(pool, "READ COMMITTED").await?;
    let query = if lock {
        "SELECT head FROM custodian_head WHERE id = 1 FOR UPDATE"
    } else {
        "SELECT head FROM custodian_head WHERE id = 1"
    };
    let head = session
        .client()?
        .query_opt(query, &[])
        .await
        .map_err(pg("read custodian head"))?
        .map(|row| rtk_codec::from_slice(&row.get::<_, Vec<u8>>(0)).map_err(Error::unreadable))
        .transpose()?;
    session.commit().await?;
    Ok(head)
}

/// Allow an arbitrarily long snapshot while records keep arriving. A
/// cancelled operation drops the session and discards its connection.
pub(crate) async fn load(
    pool: &deadpool_postgres::Pool,
    progress: &tokio::sync::Notify,
) -> Result<Loaded> {
    use futures::TryStreamExt;
    let session = bounded(Session::begin(pool, "REPEATABLE READ READ ONLY")).await?;
    let client = session.client()?;
    let head = bounded(async {
        client
            .batch_execute("SET LOCAL statement_timeout = 0")
            .await
            .map_err(pg("configure custodian snapshot"))?;
        client
            .query_opt("SELECT head FROM custodian_head WHERE id = 1", &[])
            .await
            .map_err(pg("read custodian head"))?
            .map(|row| rtk_codec::from_slice::<HeadRecord>(&row.get::<_, Vec<u8>>(0)))
            .transpose()
            .map_err(Error::unreadable)
    })
    .await?;
    let mut records = Vec::new();
    {
        const IDLE: Duration = Duration::from_secs(5);
        let stalled = |_| Error::new(Outcome::Overloaded, "custodian scan stalled");
        let rows = timeout(
            IDLE,
            client.query_raw(
                "SELECT key, sealed FROM custodian_records",
                std::iter::empty::<&i32>(),
            ),
        )
        .await
        .map_err(stalled)?
        .map_err(pg("start custodian scan"))?;
        tokio::pin!(rows);
        while let Some(row) = timeout(IDLE, rows.try_next())
            .await
            .map_err(stalled)?
            .map_err(pg("read custodian records"))?
        {
            records.push((row.get::<_, String>(0), row.get::<_, Vec<u8>>(1)));
            progress.notify_waiters();
        }
    }
    let (verifier, seeds) = bounded(async {
        let verifier = client
            .query_opt("SELECT state FROM custodian_verifier WHERE id = 1", &[])
            .await
            .map_err(pg("read verifier state"))?
            .map(|row| row.get::<_, Vec<u8>>(0));
        let seeds = client
            .query_opt("SELECT wrapped FROM custodian_seeds WHERE id = 1", &[])
            .await
            .map_err(pg("read custodian seeds"))?
            .map(|row| row.get::<_, Vec<u8>>(0));
        Ok((verifier, seeds))
    })
    .await?;
    bounded(session.commit()).await?;
    Ok(Loaded {
        head,
        records,
        verifier,
        seeds,
    })
}

pub(crate) fn signed(n: u64) -> Result<i64> {
    i64::try_from(n).map_err(|_| Error::failed("custodian head out of range"))
}

pub(crate) async fn commit(pool: &deadpool_postgres::Pool, write: Write) -> Result<()> {
    // Before COMMIT, dropping Session always discards an uncommitted
    // connection. Afterwards, serialize with that transaction on a new one.
    let session = bounded(stage(pool, &write)).await?;
    if bounded(session.commit()).await.is_ok() {
        return Ok(());
    }
    match bounded(read_head(pool, true)).await {
        Ok(Some(head)) if head == write.head => Ok(()),
        Ok(head) if head == write.expected => {
            Err(Error::failed("custodian transaction did not commit"))
        }
        _ => Err(Error::unknown("custodian commit could not be confirmed")),
    }
}

async fn stage(pool: &deadpool_postgres::Pool, write: &Write) -> Result<Session> {
    let session = Session::begin(pool, "READ COMMITTED").await?;
    let client = session.client()?;
    let current = client
        .query_opt(
            "SELECT head FROM custodian_head WHERE id = 1 FOR UPDATE",
            &[],
        )
        .await
        .map_err(pg("read custodian head"))?
        .map(|row| rtk_codec::from_slice(&row.get::<_, Vec<u8>>(0)).map_err(Error::unreadable))
        .transpose()?;
    write.check(current)?;
    let head = rtk_codec::to_vec(&write.head)?;
    let sequence = signed(write.head.anchored.sequence.0)?;
    let fencing = signed(write.head.anchored.fencing)?;
    let written = client
        .execute(
            "INSERT INTO custodian_head (id, sequence, fencing, head) VALUES (1, $1, $2, $3)
             ON CONFLICT (id) DO UPDATE SET sequence = excluded.sequence, fencing = excluded.fencing, head = excluded.head
             WHERE $4",
            &[&sequence, &fencing, &head, &write.expected.is_some()],
        )
        .await
        .map_err(pg("write custodian head"))?;
    if written != 1 {
        // Another custodian initialized the head between our read and our insert.
        return Err(Error::new(Outcome::Fenced, crate::store::HEAD_MOVED));
    }
    if write.head.pending.is_some() {
        return Ok(session);
    }
    for (key, sealed) in &write.puts {
        client
            .execute(
                "INSERT INTO custodian_records (key, sealed) VALUES ($1, $2)
                 ON CONFLICT (key) DO UPDATE SET sealed = excluded.sealed",
                &[key, &sealed.as_slice()],
            )
            .await
            .map_err(pg("write custodian record"))?;
    }
    for key in &write.deletes {
        client
            .execute("DELETE FROM custodian_records WHERE key = $1", &[key])
            .await
            .map_err(pg("delete custodian record"))?;
    }
    client
        .execute(
            "INSERT INTO custodian_verifier (id, state) VALUES (1, $1)
             ON CONFLICT (id) DO UPDATE SET state = excluded.state",
            &[&write.verifier],
        )
        .await
        .map_err(pg("write verifier state"))?;
    if let Some(seeds) = &write.seeds {
        client
            .execute(
                "INSERT INTO custodian_seeds (id, wrapped) VALUES (1, $1)
                 ON CONFLICT (id) DO UPDATE SET wrapped = excluded.wrapped",
                &[seeds],
            )
            .await
            .map_err(pg("write custodian seeds"))?;
    }
    Ok(session)
}
