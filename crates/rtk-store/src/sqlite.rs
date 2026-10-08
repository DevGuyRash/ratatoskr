//! Bounded shard writer and WAL readers. Only this thread runs SQLite writes.

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::{Scope, StoreError, StoreResult};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use tokio::sync::{Semaphore, mpsc, oneshot};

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
struct Owner {
    sender: Option<mpsc::Sender<Work>>,
    thread: Option<JoinHandle<()>>,
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[derive(Clone)]
pub(crate) struct Database {
    owner: Arc<Owner>,
    path: Option<std::path::PathBuf>,
    readers: Arc<Vec<Mutex<Connection>>>,
    reader_slots: Arc<Semaphore>,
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
        Self::from_connection(path, connection, migrate)
    }
    pub fn open_existing(
        path: &Path,
        migrate: fn(&Connection) -> StoreResult<()>,
    ) -> StoreResult<Self> {
        let connection =
            Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(error)?;
        Self::from_connection(Some(path), connection, migrate)
    }
    fn from_connection(
        path: Option<&Path>,
        connection: Connection,
        migrate: fn(&Connection) -> StoreResult<()>,
    ) -> StoreResult<Self> {
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;",
            )
            .map_err(error)?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(error)?;
        migrate(&connection)?;
        let mut readers = Vec::new();
        if let Some(path) = path {
            for _ in 0..READERS {
                let reader = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .map_err(error)?;
                reader.busy_timeout(Duration::from_secs(5)).map_err(error)?;
                readers.push(Mutex::new(reader));
            }
        }
        let (sender, receiver) = mpsc::channel(CAPACITY);
        let thread = std::thread::Builder::new()
            .name("rtk-sqlite-writer".into())
            .spawn(move || writer(connection, receiver))
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(Self {
            path: path.map(Path::to_owned),
            owner: Arc::new(Owner {
                sender: Some(sender),
                thread: Some(thread),
            }),
            readers: Arc::new(readers),
            reader_slots: Arc::new(Semaphore::new(READERS)),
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
        let (reply, mut response) = mpsc::channel(1);
        let abort_reply = reply.clone();
        self.submit(Work {
            scope,
            weight: 1,
            isolated,
            run: Box::new(move |db| {
                let result = operation(db);
                Completed {
                    success: result.is_ok(),
                    finish: Box::new(move |committed| {
                        let _ = reply
                            .try_send(result.and_then(|value| committed.result().map(|()| value)));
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

    pub async fn read<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    ) -> StoreResult<T> {
        if self.readers.is_empty() {
            return self.write(Scope::Deployment, operation).await;
        }
        let permit = self
            .reader_slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| StoreError::Backend("SQLite writer unavailable".into()))?;
        let readers = self.readers.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            for reader in readers.iter() {
                if let Ok(db) = reader.try_lock() {
                    return operation(&db);
                }
            }
            Err(StoreError::Backend("WAL reader pool unavailable".into()))
        })
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?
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
    pub async fn call<T: Send + 'static>(
        &mut self,
        operation: impl FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    ) -> StoreResult<T> {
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
    pub async fn commit(mut self) -> StoreResult<()> {
        let (reply, response) = oneshot::channel();
        self.sender
            .take()
            .ok_or(StoreError::Backend("SQLite writer unavailable".into()))?
            .send(Command::Commit(reply))
            .await
            .map_err(|_| StoreError::Backend("SQLite writer unavailable".into()))?;
        response.await.map_err(|_| StoreError::CommitUnknown)?
    }
}

fn writer(mut db: Connection, mut receiver: mpsc::Receiver<Work>) {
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
            let Ok(tx) = db.transaction_with_behavior(TransactionBehavior::Immediate) else {
                for queue in queues.values_mut() {
                    for work in queue.drain(..) {
                        (work.abort)();
                    }
                }
                queues.clear();
                rotation.clear();
                break;
            };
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
            let committed =
                if !healthy || rtk_env::failpoint!("sqlite.before_group_commit").is_err() {
                    drop(tx); // No COMMIT was sent.
                    CommitStatus::RolledBack
                } else if tx.commit().is_err()
                    || rtk_env::failpoint!("sqlite.after_group_commit").is_err()
                {
                    CommitStatus::Unknown
                } else {
                    CommitStatus::Committed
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
