//! PRD §19. Keep a scope fenced between short SQLite transactions during journal I/O.
//!
//! Take and test reservations only under BEGIN IMMEDIATE. Ordinary writers therefore
//! need only test once. No other writer can reserve until their transaction ends.
//! File locks also cover other processes and vanish on crash. Never unlink a lock file:
//! another process could then lock a different inode. Clones of an in-memory database
//! instead share its set of reserved scopes.
use super::{Arc, Mutex, Path, PathBuf, Scope, StoreError, StoreResult, encode_scope};
use std::collections::BTreeSet;
use std::fmt::Write;
use std::fs::{File, TryLockError};

#[derive(Clone)]
pub(super) enum Reservations {
    File(PathBuf),
    Memory(Arc<Mutex<BTreeSet<Scope>>>),
}

pub(super) enum Reservation {
    File {
        _scope: Lock,
        _restore: Lock,
    },
    Memory {
        set: Arc<Mutex<BTreeSet<Scope>>>,
        scope: Scope,
    },
}

/// Unlocks before it closes. A process that another thread is starting holds a copy of the open
/// file until it runs its own program, and the lock lasts as long as any copy.
pub(super) struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // Closing the last copy still releases it.
        let _ = self.0.unlock();
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let Self::Memory { set, scope } = self {
            set.lock().unwrap_or_else(|e| e.into_inner()).remove(scope);
        }
    }
}

fn scope_name(scope: Scope) -> StoreResult<String> {
    // Keep principal and space IDs out of directory listings.
    let mut name = String::with_capacity(64);
    for byte in rtk_crypto::sha256(&encode_scope(scope)?) {
        write!(name, "{byte:02x}").expect("writing to a String");
    }
    Ok(name)
}

fn busy() -> StoreError {
    StoreError::Refused(rtk_types::Outcome::Overloaded)
}

fn open(path: &Path, suffix: &str, create: bool) -> std::io::Result<File> {
    let mut name = path.as_os_str().to_owned();
    name.push(".rtk-");
    name.push(suffix);
    File::options()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .open(name)
}

fn lock(file: File, shared: bool) -> StoreResult<Lock> {
    let result = if shared {
        file.try_lock_shared()
    } else {
        file.try_lock()
    };
    match result {
        Ok(()) => Ok(Lock(file)),
        Err(TryLockError::WouldBlock) => Err(busy()),
        Err(TryLockError::Error(e)) => Err(StoreError::Backend(e.to_string())),
    }
}

impl Reservations {
    pub(super) fn reserve(&self, scope: Scope) -> StoreResult<Reservation> {
        match self {
            Self::File(path) => {
                let create = |suffix: &str| {
                    open(path, suffix, true).map_err(|e| StoreError::Backend(e.to_string()))
                };
                Ok(Reservation::File {
                    _scope: lock(create(&scope_name(scope)?)?, false)?,
                    _restore: lock(create("restore")?, true)?,
                })
            }
            Self::Memory(set) => {
                if !set.lock().unwrap_or_else(|e| e.into_inner()).insert(scope) {
                    return Err(busy());
                }
                Ok(Reservation::Memory {
                    set: set.clone(),
                    scope,
                })
            }
        }
    }

    // Ordinary transactions do not need to leave a file behind or touch the restore lock.
    pub(super) fn check(&self, scope: Scope) -> StoreResult<()> {
        match self {
            Self::File(path) => check_file(path, &scope_name(scope)?),
            Self::Memory(set)
                if set
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&scope) =>
            {
                Err(busy())
            }
            Self::Memory(_) => Ok(()),
        }
    }

    pub(super) fn check_restore_change(&self) -> StoreResult<()> {
        match self {
            Self::File(path) => check_file(path, "restore"),
            Self::Memory(set) if !set.lock().unwrap_or_else(|e| e.into_inner()).is_empty() => {
                Err(busy())
            }
            Self::Memory(_) => Ok(()),
        }
    }
}

fn check_file(path: &Path, suffix: &str) -> StoreResult<()> {
    match open(path, suffix, false) {
        Ok(file) => lock(file, false).map(drop),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StoreError::Backend(e.to_string())),
    }
}

// Wait outside the writer, up to SQLite's usual busy timeout.
pub(super) async fn admitted<T, F: Future<Output = StoreResult<T>>>(
    mut start: impl FnMut() -> F,
) -> StoreResult<T> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match start().await {
            Err(StoreError::Refused(rtk_types::Outcome::Overloaded))
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            result => return result,
        }
    }
}
