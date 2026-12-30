//! Bounded shard writer and WAL readers. Only this thread runs SQLite writes.

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::{Scope, StoreError, StoreResult};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use tokio::sync::{mpsc, oneshot};

const CAPACITY: usize = 128;
const BATCH: usize = 64;
const READERS: usize = 4;

#[derive(Clone, Copy)]
enum CommitStatus {
    Committed,
    RolledBack,
    Unknown,
}
impl CommitStatus {
    fn result(self) -> StoreResult<()> {
        match self {
            Self::Committed => Ok(()),
            Self::RolledBack => Err(StoreError::Backend(
                "SQLite transaction rolled back before commit".into(),
            )),
            Self::Unknown => Err(StoreError::CommitUnknown),
        }
    }
}
type Finish = Box<dyn FnOnce(CommitStatus) + Send>;
struct Completed {
    success: bool,
    finish: Finish,
}
struct Work {
    scope: Scope,
    weight: u16,
    isolated: bool,
    run: Box<dyn FnOnce(&Connection) -> Completed + Send>,
    abort: Box<dyn FnOnce() + Send>,
}
type Read = Box<dyn FnOnce(&Connection) + Send>;
struct Owner {
    sender: Option<mpsc::Sender<Work>>,
    reads: Option<mpsc::Sender<Read>>,
    threads: Vec<JoinHandle<()>>,
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.sender.take();
        self.reads.take();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

#[derive(Clone)]
pub(crate) struct Database {
    owner: Arc<Owner>,
    path: Option<std::path::PathBuf>,
}

impl Database {
    pub fn open(
        path: Option<&Path>,
        migrate: fn(&Connection) -> StoreResult<()>,
    ) -> StoreResult<Self> {
        let connection = match path {
            Some(p) => Connection::open(p),
            None => Connection::open_in_memory(),
        }
        .map_err(error)?;
        Self::from_connection(path, connection, migrate, None)
    }
    pub fn open_existing(
        path: &Path,
        migrate: fn(&Connection) -> StoreResult<()>,
    ) -> StoreResult<Self> {
        let connection =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(error)?;
        Self::from_connection(Some(path), connection, migrate, None)
    }
    /// §5.1. Compare before any writer can run. A newer record survives until the caller
    /// has durably declared a restore and allowed the first new transaction.
    pub fn open_observed(
        path: &Path,
        migrate: fn(&Connection) -> StoreResult<()>,
        record: &Path,
    ) -> StoreResult<(Self, bool)> {
        let connection = Connection::open(path).map_err(error)?;
        let progress = Progress::load(record).map_err(|error| record_error(record, error))?;
        let current = version(&connection)?;
        let older = current < progress.seen;
        if current > progress.seen {
            progress
                .publish(current)
                .map_err(|error| record_error(record, error))?;
        }
        let database = Self::from_connection(Some(path), connection, migrate, Some(progress))?;
        Ok((database, older))
    }

    fn from_connection(
        path: Option<&Path>,
        connection: Connection,
        migrate: fn(&Connection) -> StoreResult<()>,
        progress: Option<Progress>,
    ) -> StoreResult<Self> {
        configure(&connection)?;
        migrate(&connection)?;
        let mut owner = Owner {
            sender: None,
            reads: None,
            threads: Vec::new(),
        };
        if let Some(path) = path {
            let (tx, rx) = mpsc::channel::<Read>(CAPACITY);
            owner.reads = Some(tx);
            let pending = Arc::new(Mutex::new(rx));
            for _ in 0..READERS {
                let reader = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .map_err(error)?;
                reader.busy_timeout(Duration::from_secs(5)).map_err(error)?;
                let pending = pending.clone();
                owner.threads.push(
                    std::thread::Builder::new()
                        .name("rtk-sqlite-reader".into())
                        .stack_size(rtk_env::STACK)
                        .spawn(move || {
                            loop {
                                // Only dequeue under the lock. WAL reads run concurrently.
                                let next = pending
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .blocking_recv();
                                let Some(read) = next else { break };
                                read(&reader);
                            }
                        })
                        .map_err(|e| StoreError::Backend(e.to_string()))?,
                );
            }
        }
        let (sender, receiver) = mpsc::channel(CAPACITY);
        let thread = std::thread::Builder::new()
            .name("rtk-sqlite-writer".into())
            .stack_size(rtk_env::STACK)
            .spawn(move || writer(connection, receiver, progress))
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        owner.sender = Some(sender);
        owner.threads.push(thread);
        Ok(Self {
            path: path.map(Path::to_path_buf),
            owner: Arc::new(owner),
        })
    }

    pub async fn checkpoint(&self) -> StoreResult<()> {
        let Some(path) = self.path.clone() else {
            return Ok(());
        };
        tokio::task::spawn_blocking(move || {
            let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)
                .map_err(error)?;
            connection
                .busy_timeout(Duration::from_secs(5))
                .map_err(error)?;
            let busy: i64 = connection
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
                .map_err(error)?;
            if busy != 0 {
                return Err(StoreError::Backend(
                    "SQLite WAL checkpoint is busy; retry cleanup".into(),
                ));
            }
            Ok(())
        })
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))??;
        Ok(())
    }

    async fn submit(&self, work: Work) -> StoreResult<()> {
        self.owner
            .sender
            .as_ref()
            .ok_or(StoreError::Backend("SQLite writer unavailable".into()))?
            .send(work)
            .await
            .map_err(|_| StoreError::Backend("SQLite writer unavailable".into()))
    }

    pub async fn write<T: Send + 'static>(
        &self,
        scope: Scope,
        operation: impl FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    ) -> StoreResult<T> {
        self.write_inner(scope, false, operation).await
    }
    pub async fn write_isolated<T: Send + 'static>(
        &self,
        scope: Scope,
        operation: impl FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    ) -> StoreResult<T> {
        self.write_inner(scope, true, operation).await
    }
    async fn write_inner<T: Send + 'static>(
        &self,
        scope: Scope,
        isolated: bool,
        operation: impl FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    ) -> StoreResult<T> {
        rtk_env::log::transaction(
            async {
                let (reply, mut response) = mpsc::channel(1);
                let abort_reply = reply.clone();
                let diagnostics = rtk_env::log::Context::current();
                self.submit(Work {
                    scope,
                    weight: 1,
                    isolated,
                    run: Box::new(move |db| {
                        let result = diagnostics.enter(|| operation(db));
                        Completed {
                            success: result.is_ok(),
                            finish: Box::new(move |committed| {
                                let _ = reply.try_send(
                                    result.and_then(|value| committed.result().map(|()| value)),
                                );
                            }),
                        }
                    }),
                    abort: Box::new(move || {
                        let _ = abort_reply.try_send(Err(StoreError::Backend(
                            "SQLite transaction rolled back before commit".into(),
                        )));
                    }),
                })
                .await?;
                response.recv().await.ok_or(StoreError::CommitUnknown)?
            }
            .await,
        )
    }

    pub async fn read<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    ) -> StoreResult<T> {
        let Some(reads) = &self.owner.reads else {
            return self.write(Scope::Deployment, operation).await;
        };
        let (reply, response) = oneshot::channel();
        let unavailable = || StoreError::Backend("SQLite reader unavailable".into());
        reads
            .send(Box::new(move |db| {
                if !reply.is_closed() {
                    // One snapshot for the whole operation: a space can move, or an entry be
                    // applied, between two of its statements.
                    let result = db
                        .unchecked_transaction()
                        .map_err(error)
                        .and_then(|_snapshot| operation(db));
                    let _ = reply.send(result);
                }
            }))
            .await
            .map_err(|_| unavailable())?;
        response.await.map_err(|_| unavailable())?
    }

    pub async fn session(
        &self,
        scope: Scope,
        weight: u16,
        check: impl FnOnce(&Connection) -> StoreResult<()> + Send + 'static,
    ) -> StoreResult<Session> {
        self.session_inner(scope, weight, false, check).await
    }
    pub async fn isolated_session(
        &self,
        scope: Scope,
        check: impl FnOnce(&Connection) -> StoreResult<()> + Send + 'static,
    ) -> StoreResult<Session> {
        self.session_inner(scope, 1, true, check).await
    }
    async fn session_inner(
        &self,
        scope: Scope,
        weight: u16,
        isolated: bool,
        check: impl FnOnce(&Connection) -> StoreResult<()> + Send + 'static,
    ) -> StoreResult<Session> {
        let (sender, mut receiver) = mpsc::channel(1);
        let (ready, mut waiting) = mpsc::channel(1);
        let abort_ready = ready.clone();
        self.submit(Work {
            scope,
            weight: weight.max(1),
            isolated,
            run: Box::new(move |db| {
                let checked = check(db);
                let valid = checked.is_ok();
                if ready.blocking_send(checked).is_err() || !valid {
                    return Completed {
                        success: false,
                        finish: Box::new(|_| {}),
                    };
                }
                while let Some(command) = receiver.blocking_recv() {
                    match command {
                        Command::Call(call) => {
                            if !call(db) {
                                break;
                            }
                        }
                        Command::Commit(reply) => {
                            return Completed {
                                success: true,
                                finish: Box::new(move |committed| {
                                    let _ = reply.send(committed.result());
                                }),
                            };
                        }
                    }
                }
                Completed {
                    success: false,
                    finish: Box::new(|_| {}),
                }
            }),
            abort: Box::new(move || {
                let _ = abort_ready.blocking_send(Err(StoreError::Backend(
                    "SQLite transaction rolled back before commit".into(),
                )));
            }),
        })
        .await?;
        waiting
            .recv()
            .await
            .ok_or(StoreError::Backend("SQLite writer unavailable".into()))??;
        Ok(Session {
            sender: Some(sender),
            _database: self.clone(),
        })
    }
}

enum Command {
    Call(Box<dyn FnOnce(&Connection) -> bool + Send>),
    Commit(oneshot::Sender<StoreResult<()>>),
}

// Sender drops before the owner: dropping a transaction wakes its writer and rolls it back.
pub(crate) struct Session {
    sender: Option<mpsc::Sender<Command>>,
    _database: Database,
}
impl Session {
    pub fn rollback(&mut self) {
        self.sender.take();
    }

    /// A routed principal lookup uses the first shard's WAL reader. Keep the
    /// same rollback-on-cancellation guarantee as a call on this shard.
    pub async fn read_from<T: Send + 'static>(
        &mut self,
        database: &Database,
        operation: impl FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    ) -> StoreResult<T> {
        let sender = self
            .sender
            .take()
            .ok_or(StoreError::Backend("SQLite writer unavailable".into()))?;
        let result = database.read(operation).await?;
        self.sender = Some(sender);
        Ok(result)
    }

    pub async fn call<T: Send + 'static>(
        &mut self,
        operation: impl FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    ) -> StoreResult<T> {
        rtk_env::log::transaction(
            async {
                // Move the channel into this future. Cancellation closes it and rolls the
                // session back even if the caller retains the transaction object.
                let sender = self
                    .sender
                    .take()
                    .ok_or(StoreError::Backend("SQLite writer unavailable".into()))?;
                let (reply, response) = oneshot::channel();
                sender
                    .send(Command::Call(Box::new(move |db| {
                        let result = operation(db);
                        let valid = result.is_ok();
                        reply.send(result).is_ok() && valid
                    })))
                    .await
                    .map_err(|_| StoreError::Backend("SQLite writer unavailable".into()))?;
                let result = response.await.map_err(|_| {
                    StoreError::Backend("SQLite transaction response lost before commit".into())
                })??;
                self.sender = Some(sender);
                Ok(result)
            }
            .await,
        )
    }
    pub async fn commit(mut self) -> StoreResult<()> {
        rtk_env::log::transaction(
            async {
                let (reply, response) = oneshot::channel();
                self.sender
                    .take()
                    .ok_or(StoreError::Backend("SQLite writer unavailable".into()))?
                    .send(Command::Commit(reply))
                    .await
                    .map_err(|_| StoreError::Backend("SQLite writer unavailable".into()))?;
                response.await.map_err(|_| StoreError::CommitUnknown)?
            }
            .await,
        )
    }
}

fn configure(connection: &Connection) -> StoreResult<()> {
    connection
        .execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA secure_delete=ON;")
        .map_err(error)?;
    connection
        .busy_timeout(Duration::from_secs(5))
        .map_err(error)
}

fn version(db: &Connection) -> StoreResult<i64> {
    if !db.table_exists(None, "rtk_local_progress").map_err(error)? {
        db.execute_batch("BEGIN IMMEDIATE;
            CREATE TABLE rtk_local_progress(id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL);
            INSERT INTO rtk_local_progress VALUES(1,0); COMMIT;").map_err(error)?;
    }
    db.query_row(
        "SELECT version FROM rtk_local_progress WHERE id=1",
        [],
        |row| row.get(0),
    )
    .map_err(error)
}

/// §5.1. The separate record has one row and one writer. A WAL commit normally
/// needs one extra sync per changed group, without replacing a directory entry.
/// Never attach this database to the data transaction. A power cut between commits
/// can leave the observation behind (caught up on open), never ahead of durable data.
struct Progress {
    record: Connection,
    seen: i64,
}

fn record_error(path: &Path, error: StoreError) -> StoreError {
    StoreError::Progress {
        path: path.to_owned(),
        reason: error.to_string(),
    }
}

impl Progress {
    fn load(path: &Path) -> StoreResult<Self> {
        let file = match rtk_crypto::private_fs::open(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                rtk_crypto::private_fs::create(path)
            }
            result => result,
        }
        .map_err(|e| StoreError::Backend(format!("embedded broker progress: {e}")))?;
        drop(file);
        let record = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(error)?;
        configure(&record)?;
        let seen = version(&record)?;
        Ok(Self { record, seen })
    }

    fn publish(&self, version: i64) -> StoreResult<()> {
        rtk_env::failpoint!("sqlite.progress_sync")
            .map_err(|_| StoreError::Backend(std::io::ErrorKind::StorageFull.to_string()))?;
        self.record
            .execute(
                "UPDATE rtk_local_progress SET version=max(version,?1) WHERE id=1",
                [version],
            )
            .map_err(error)?;
        Ok(())
    }
}

/// §19. Carry readable observations into a writable fallback without touching the
/// read-only source. The caller holds the broker identity lock. SQLite needs a
/// writable directory to recover a WAL left by a crash, so recover a private copy.
pub fn inherit_progress(source: &Path, destination: &Path) -> StoreResult<()> {
    let io_error = |e: std::io::Error| {
        StoreError::Backend(format!(
            "{} to {}: {e}",
            source.display(),
            destination.display()
        ))
    };
    let scratch = tempfile::tempdir_in(destination).map_err(io_error)?;
    for entry in std::fs::read_dir(source).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !(matches!(name, "primary" | "authority" | "evidence")
            || name.len() == 32 && name.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            continue;
        }
        for suffix in ["", "-wal"] {
            let file = format!("{name}{suffix}");
            let mut input = match rtk_crypto::private_fs::open(source.join(&file)) {
                Err(e) if !suffix.is_empty() && e.kind() == std::io::ErrorKind::NotFound => {
                    continue;
                }
                other => other.map_err(io_error)?,
            };
            let mut output =
                rtk_crypto::private_fs::create(scratch.path().join(file)).map_err(io_error)?;
            std::io::copy(&mut input, &mut output).map_err(io_error)?;
        }
        let prior = Progress::load(&scratch.path().join(name))
            .map_err(|error| record_error(&source.join(name), error))?;
        let target = destination.join(name);
        let current = Progress::load(&target).map_err(|error| record_error(&target, error))?;
        if prior.seen > current.seen {
            current
                .publish(prior.seen)
                .map_err(|error| record_error(&target, error))?;
        }
    }
    Ok(())
}

fn writer(mut db: Connection, mut receiver: mpsc::Receiver<Work>, progress: Option<Progress>) {
    // Keep an unpublished commit through a retry that makes no changes (e.g. dedup).
    let mut unpublished: Option<(&Progress, i64)> = None;
    let mut queues: BTreeMap<Scope, VecDeque<Work>> = BTreeMap::new();
    let mut rotation = VecDeque::new();
    while let Some(first) = receiver.blocking_recv() {
        enqueue(first, &mut queues, &mut rotation);
        for _ in 1..CAPACITY {
            let Ok(work) = receiver.try_recv() else {
                break;
            };
            enqueue(work, &mut queues, &mut rotation);
        }
        while !rotation.is_empty() {
            // Publish the preceding group before allowing even an isolated writer to run.
            let ready = unpublished.take().is_none_or(|(record, version)| {
                if record.publish(version).is_err() {
                    unpublished = Some((record, version));
                    return false;
                }
                true
            });
            let Some(Ok(tx)) =
                ready.then(|| db.transaction_with_behavior(TransactionBehavior::Immediate))
            else {
                for queue in queues.values_mut() {
                    for work in queue.drain(..) {
                        (work.abort)();
                    }
                }
                queues.clear();
                rotation.clear();
                break;
            };
            let before = tx.total_changes();
            let mut finished = Vec::new();
            let mut count = 0;
            let mut healthy = true;
            'batch: while count < BATCH {
                let Some(scope) = rotation.pop_front() else {
                    break;
                };
                let mut isolated_done = false;
                if let Some(queue) = queues.get_mut(&scope) {
                    let weight = queue.front().map_or(1, |w| w.weight) as usize;
                    for _ in 0..weight.min(BATCH - count) {
                        if count > 0 && queue.front().is_some_and(|w| w.isolated) {
                            rotation.push_front(scope);
                            break 'batch;
                        }
                        let Some(work) = queue.pop_front() else {
                            break;
                        };
                        count += 1;
                        isolated_done = work.isolated;
                        if tx.execute_batch("SAVEPOINT rtk_work").is_err() {
                            healthy = false;
                            break;
                        }
                        let completed = (work.run)(&tx);
                        let sql = if completed.success {
                            "RELEASE rtk_work"
                        } else {
                            "ROLLBACK TO rtk_work; RELEASE rtk_work"
                        };
                        if tx.execute_batch(sql).is_err() {
                            (completed.finish)(CommitStatus::RolledBack);
                            healthy = false;
                            break;
                        }
                        finished.push(completed.finish);
                        if isolated_done {
                            break;
                        }
                    }
                    if !queue.is_empty() {
                        rotation.push_back(scope);
                    } else {
                        queues.remove(&scope);
                    }
                }
                if !healthy || isolated_done {
                    break;
                }
            }
            let mut observation = None;
            if healthy
                && let Some(record) = &progress
                && tx.total_changes() != before
            {
                // After a restore start above the previous high-water mark, even when this
                // database was missing altogether. Overflow fails the transaction.
                match tx.query_row(
                    "UPDATE rtk_local_progress SET version=max(version,?1)+1 WHERE id=1 RETURNING version",
                    [record.seen], |row| row.get::<_, i64>(0),
                ) {
                    Ok(version) => observation = Some((record, version)),
                    Err(_) => healthy = false,
                }
            }
            let committed =
                if !healthy || rtk_env::failpoint!("sqlite.before_group_commit").is_err() {
                    drop(tx); // No COMMIT was sent.
                    CommitStatus::RolledBack
                } else if tx.commit().is_err() {
                    CommitStatus::Unknown
                } else {
                    unpublished =
                        observation.filter(|(record, version)| record.publish(*version).is_err());
                    if unpublished.is_some()
                        || rtk_env::failpoint!("sqlite.after_group_commit").is_err()
                    {
                        CommitStatus::Unknown
                    } else {
                        CommitStatus::Committed
                    }
                };
            for finish in finished {
                finish(committed);
            }
        }
    }
}
fn enqueue(
    work: Work,
    queues: &mut BTreeMap<Scope, VecDeque<Work>>,
    rotation: &mut VecDeque<Scope>,
) {
    if !queues.contains_key(&work.scope) {
        rotation.push_back(work.scope);
    }
    queues.entry(work.scope).or_default().push_back(work);
}
pub(crate) fn error(error: rusqlite::Error) -> StoreError {
    StoreError::Backend(error.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn sqlite_requests_drive_flushes() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        super::configure(&db).unwrap();
        assert!(
            db.query_row("PRAGMA fullfsync", [], |row| row.get::<_, bool>(0))
                .unwrap()
        );
    }
}
