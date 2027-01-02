//! What tells a server from a copy of it (PRD §19).
//!
//! A backup brings back whoever was removed since, and forgets which effects happened. Copies are
//! also made by tools that know nothing of Ratatoskr, so nothing can rely on a mark that says
//! "copy". It is the other way round: a state is a copy unless it holds a claim, the file `place`,
//! that fits the machine, the path and the very file it lies in. A tool that copies the state makes
//! another file.
//!
//! Only four things claim a place: `rtkd server init`, a broker's first start in a directory that
//! never held one, `rtkd server restore` of an unused final backup, and a broker that found both of
//! its journals complete. A claim that does not fit is left as it is, so a disk that comes back to
//! its machine is whole again.
//!
//! A personal broker is bound to the machine, but its folder can move (§4.4, §5.1).
//! Its SQLite writers keep separate progress records. Only a strictly newer observation
//! counts as evidence of a restore.
//!
//! What a place claim cannot tell: a snapshot or an image of a whole system, which carries the machine's ID
//! with it, wherever it runs; an image or a snapshot of a disk or a file system that was put back into
//! the same machine; and files written back over the existing ones. Where the journals are kept
//! elsewhere and went on since, `tenure` finds these out.
use rtk_crypto::private_fs::canonical;
use rtk_env::log::{Step, note};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
    time::{Duration, UNIX_EPOCH},
};

/// The claim, in the state directory it speaks of.
pub const CLAIM: &str = "place";
/// Held by the one process that runs the state.
pub const LOCK: &str = "place.lock";

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Claim {
    /// The server itself, where this says.
    Here(Place),
    /// A copy, wherever it is.
    Copy,
    /// A final backup took the server away.
    Moved(Move),
}

/// Where a claim holds. What a platform does not tell is absent, and compared as such.
#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Place {
    machine: Option<String>,
    path: String,
    /// A file system gives a freed number out again, so the time goes with it.
    inode: Option<u64>,
    created: Option<Duration>,
}

/// Which final backup a server went into.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Move {
    pub to: PathBuf,
    /// The backup's own name for itself.
    pub id: String,
}

/// What a state directory is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Standing {
    /// The server itself.
    Here,
    /// A copy, or the server after its disk or machine was changed: nothing tells which.
    Copy(Copied),
    /// The server is elsewhere since a final backup.
    Moved(Move),
    /// No claim was ever made here.
    Unclaimed,
}

/// What shows that a state is a copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Copied {
    /// It was restored or started as one.
    Declared,
    OtherMachine,
    /// It belongs at this path.
    OtherPath(String),
    OtherFile,
    /// There is no claim, or none that can be read.
    Unknown,
}
impl std::fmt::Display for Copied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declared => f.write_str("it was restored from a backup that may miss something"),
            Self::OtherMachine => f.write_str("it was made on another machine"),
            Self::OtherPath(path) => write!(f, "it was made in {path}"),
            Self::OtherFile => f.write_str(
                "its files were put here by a tool that copies files, or the disk was replaced",
            ),
            Self::Unknown => f.write_str("nothing shows that it is the original"),
        }
    }
}

impl Place {
    fn of(file: &File, path: &Path) -> io::Result<Self> {
        let about = file.metadata()?;
        #[cfg(unix)]
        let inode = Some(std::os::unix::fs::MetadataExt::ino(&about));
        #[cfg(not(unix))]
        let inode = None;
        Ok(Self {
            machine: rtk_crypto::MachineId::detect()
                .ok()
                .map(|machine| data_encoding::HEXLOWER.encode(&machine.binding())),
            path: path.to_string_lossy().into_owned(),
            inode,
            created: about
                .created()
                .ok()
                .and_then(|at| at.duration_since(UNIX_EPOCH).ok()),
        })
    }
}

/// What the state in `directory` is.
pub fn standing(directory: &Path) -> io::Result<Standing> {
    let file = match File::open(directory.join(CLAIM)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Standing::Unclaimed),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    (&file).take(64 * 1024).read_to_end(&mut bytes)?;
    // Made, and the process ended before it was written.
    if bytes.is_empty() {
        return Ok(Standing::Unclaimed);
    }
    // A longer claim may have stood here before: only the first line counts.
    let line = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    Ok(match serde_json::from_slice(line) {
        Err(_) => Standing::Copy(Copied::Unknown),
        Ok(Claim::Copy) => Standing::Copy(Copied::Declared),
        Ok(Claim::Moved(moved)) => Standing::Moved(moved),
        Ok(Claim::Here(claimed)) => {
            let here = Place::of(&file, &canonical(directory)?)?;
            if claimed == here {
                Standing::Here
            } else if claimed.machine != here.machine {
                Standing::Copy(Copied::OtherMachine)
            } else if claimed.path != here.path {
                Standing::Copy(Copied::OtherPath(claimed.path))
            } else {
                Standing::Copy(Copied::OtherFile)
            }
        }
    })
}

/// Claim that the server is the state in `directory`, which will lie at the canonical `path`.
pub fn claim(directory: &Path, path: &Path) -> io::Result<()> {
    write(directory, |file| Ok(Claim::Here(Place::of(file, path)?)))
}

/// Say that the state in `directory` is a copy.
pub fn declare_copy(directory: &Path) -> io::Result<()> {
    write(directory, |_| Ok(Claim::Copy))
}

/// Say that the server went into a final backup.
pub fn declare_moved(directory: &Path, moved: &Move) -> io::Result<()> {
    write(directory, |_| Ok(Claim::Moved(moved.clone())))
}

/// Say nothing about the state in `directory` any more.
pub fn withdraw(directory: &Path) -> io::Result<()> {
    std::fs::remove_file(directory.join(CLAIM))?;
    rtk_crypto::private_fs::sync_directory(directory)
}

/// Write in place and never by rename, because the claim names its own file. One short write: an
/// interrupted one leaves the old claim or the new one.
fn write(directory: &Path, claim: impl FnOnce(&File) -> io::Result<Claim>) -> io::Result<()> {
    let path = directory.join(CLAIM);
    let mut file = match OpenOptions::new().read(true).write(true).open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            rtk_crypto::private_fs::create(&path)?
        }
        Err(error) => return Err(error),
    };
    let mut text = serde_json::to_vec(&claim(&file)?).map_err(io::Error::other)?;
    text.push(b'\n');
    file.rewind()?;
    file.write_all(&text)?;
    file.sync_all()?;
    file.set_len(text.len() as u64)?;
    file.sync_all()?;
    rtk_crypto::private_fs::sync_directory(directory)
}

/// The right to run the state in one directory, until this is dropped or the process ends.
#[derive(Debug)]
pub struct Held(#[allow(dead_code)] File);

/// Take that right, or `None` while another process has it.
pub fn hold(directory: &Path) -> io::Result<Option<Held>> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(directory.join(LOCK))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(Held(file))),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

/// Check the public machine binding before starting any of the installation's services.
/// A new installation has no broker yet. Its first broker launch records the binding.
pub fn check_embedded_machine(directory: &Path) -> crate::BrokerResult<()> {
    embedded_machine(directory, false)
}

/// Direct broker starts check the same binding even when explicitly restoring a backup.
/// This is independent of the restore declaration, which can later be cleared.
pub(crate) fn embedded_machine(directory: &Path, bind: bool) -> crate::BrokerResult<()> {
    let path = directory.join("embedded-machine");
    let current = || {
        rtk_crypto::MachineId::detect()
            .map(|id| id.binding())
            .map_err(|error| crate::BrokerError::from_outcome(&error))
    };
    let mut file = match File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if bind {
                crate::witnessing::persist(&path, &current()?)?;
            }
            return Ok(());
        }
        Err(_) => {
            return Err(crate::BrokerError::Failed(
                "read personal broker machine binding",
            ));
        }
    };
    let mut saved = [0; 32];
    file.read_exact(&mut saved)
        .map_err(|_| crate::BrokerError::Failed("short personal broker machine binding"))?;
    if saved != current()? {
        return Err(crate::BrokerError::OtherMachine);
    }
    Ok(())
}

/// §5.1. The identity lock also covers two installations with disjoint writable volumes.
/// Linux abstract sockets need no writable host directory. The record lock also protects
/// shared volumes across network namespaces.
pub(crate) struct Personal {
    pub records: PathBuf,
    _held: Held,
    #[cfg(target_os = "linux")]
    _identity: std::os::unix::net::UnixDatagram,
    #[cfg(not(target_os = "linux"))]
    _identity: Held,
}

fn at(path: &Path, error: impl std::fmt::Display) -> crate::BrokerError {
    crate::BrokerError::Config(format!(
        "personal broker progress in {}: {error}",
        path.display()
    ))
}

/// Resolve symlinks and, on Unix, aliases such as bind mounts.
pub(crate) fn same_directory(one: &Path, other: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let a = one.metadata()?;
        let b = other.metadata()?;
        Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
    }
    #[cfg(not(unix))]
    {
        Ok(canonical(one)? == canonical(other)?)
    }
}

pub(crate) fn advice(directory: &Path) -> String {
    format!(
        "Stop the original. For a complete replacement, move the original away and start normally. If anything may be missing, check [state] dir and run rtkd broker --config '{}' --restored once. With local journals that blocks authority changes and E2/E3 work until you accept what may be missing: rtkd broker --config '{0}' --accept-loss.",
        directory.join("broker.toml").display()
    )
}

pub(crate) fn progress_error(
    directory: &Path,
    path: &Path,
    error: impl std::fmt::Display,
) -> crate::BrokerError {
    at(
        path,
        format!(
            "{error}. Check free space, quota and private access for the broker user. Check and repair the counters before retrying. Only if the counters are lost, set the damaged counter folder aside and declare a restore. {}",
            advice(directory)
        ),
    )
}

fn original_present(
    original: &Path,
    directory: &Path,
    broker: rtk_proto::BrokerId,
) -> io::Result<bool> {
    if same_directory(original, directory)? {
        return Ok(false);
    }
    Ok(crate::keys::existing_broker(original)? == broker)
}

/// Each path is independent evidence. The last address in this parent may
/// point back here even when the copy remembers another installation.
fn check_owner(
    path: &Path,
    directory: &Path,
    broker: rtk_proto::BrokerId,
) -> crate::BrokerResult<()> {
    let original: PathBuf = match std::fs::read(path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|e| progress_error(directory, path, e))?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(progress_error(directory, path, e)),
    };
    match original_present(&original, directory, broker) {
        Ok(false) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(())
        }
        Ok(true) => Err(at(
            directory,
            format!(
                "original still present at {}. {}",
                original.display(),
                advice(directory)
            ),
        )),
        Err(e) => Err(at(
            &original,
            format!(
                "cannot verify original for {}: {e}. Restore access to the original and retry. {}",
                directory.display(),
                advice(directory)
            ),
        )),
    }
}

impl Personal {
    /// Called only after the durable restore declaration, while both locks are held.
    pub(crate) fn remember(&self, directory: &Path) -> crate::BrokerResult<()> {
        let directory = canonical(directory).map_err(|e| at(directory, e))?;
        let bytes = serde_json::to_vec(&directory).map_err(|e| at(&directory, e))?;
        for path in [directory.join("progress-owner"), self.records.join("owner")] {
            crate::witnessing::persist(&path, &bytes)
                .map_err(|e| progress_error(&directory, &path, e))?;
        }
        Ok(())
    }
}

fn fallback(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::PermissionDenied
            | io::ErrorKind::ReadOnlyFilesystem
            | io::ErrorKind::StorageFull
            | io::ErrorKind::QuotaExceeded
    )
}

pub(crate) fn personal(
    directory: &Path,
    restored: bool,
    progress_dir: Option<&Path>,
) -> crate::BrokerResult<Personal> {
    let directory = canonical(directory).map_err(|e| at(directory, e))?;
    let installation = if directory.ends_with("broker") {
        directory.parent().unwrap_or(&directory)
    } else {
        &directory
    };
    let (broker, lock_name) = crate::keys::personal_identity(&directory)?;
    let name = format!(
        ".ratatoskr-progress-{}",
        data_encoding::HEXLOWER.encode(broker.as_bytes())
    );
    let failed = |path: &Path, error: io::Error| progress_error(&directory, path, error);
    let advice = advice(&directory);
    let busy = || {
        at(
            &directory,
            format!("this broker already runs on this machine. {advice}"),
        )
    };
    #[cfg(target_os = "linux")]
    let identity = {
        use std::os::{
            linux::net::SocketAddrExt,
            unix::net::{SocketAddr, UnixDatagram},
        };
        let addr =
            SocketAddr::from_abstract_name(lock_name.as_slice()).map_err(|e| at(&directory, e))?;
        UnixDatagram::bind_addr(&addr).map_err(|e| {
            if e.kind() == io::ErrorKind::AddrInUse {
                busy()
            } else {
                at(&directory, e)
            }
        })?
    };
    let create = |path: &Path| -> io::Result<()> {
        #[cfg(windows)]
        rtk_crypto::private_fs::directory(path)?;
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt};
            match std::fs::DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => rtk_crypto::private_fs::sync_directory(path.parent().unwrap_or(path))?,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            let meta = path.symlink_metadata()?;
            if !meta.is_dir()
                || meta.mode() & 0o077 != 0
                || meta.uid() != directory.metadata()?.uid()
            {
                return Err(io::Error::other(
                    "expected a private directory owned by the broker user",
                ));
            }
        }
        Ok(())
    };
    #[cfg(not(target_os = "linux"))]
    let identity = {
        let lock = std::env::temp_dir().join(data_encoding::HEXLOWER.encode(lock_name.as_slice()));
        create(&lock).map_err(|e| failed(&lock, e))?;
        hold(&lock)
            .map_err(|e| failed(&lock, e))?
            .ok_or_else(busy)?
    };
    let local = installation.join(&name);
    let parent = installation.parent().unwrap_or(installation);
    let sibling = parent.join(&name);
    let acquire = |path: &Path| {
        create(path)?;
        hold(path)
    };
    let (records, held, previous) = if let Some(root) = progress_dir {
        let records = root.join(&name);
        if !records.is_absolute() {
            return Err(at(&records, "progress_dir must be absolute"));
        }
        let held = acquire(&records).map_err(|e| failed(&records, e))?;
        (records, held, None)
    } else {
        // An existing lock file can open even on a full filesystem. Check
        // that we can also create and write the next owner file here.
        let outside = acquire(&sibling).and_then(|held| {
            if held.is_some() {
                let mut probe = tempfile::tempfile_in(&sibling)?;
                probe.write_all(directory.as_os_str().as_encoded_bytes())?;
                probe.sync_all()?;
            }
            Ok(held)
        });
        match outside {
            Ok(held) => (sibling.clone(), held, Some(&local)),
            Err(e) if fallback(e.kind()) => {
                let held = acquire(&local).map_err(|e| failed(&local, e))?;
                (local.clone(), held, Some(&sibling))
            }
            Err(e) => return Err(failed(&sibling, e)),
        }
    };
    let held = held.ok_or_else(busy)?;
    // The shared owner survives an in-place rollback. The local one accompanies a copy
    // even if the copy is tried under an entirely different parent.
    let previous = match previous {
        Some(path) if path != &records && path.try_exists().map_err(|e| failed(path, e))? => {
            Some(path)
        }
        _ => None,
    };
    if let Some(path) = previous {
        create(path).map_err(|e| failed(path, e))?;
    }
    let origin = directory.join("progress-owner");
    if !restored {
        check_owner(&records.join("owner"), &directory, broker)?;
        check_owner(&origin, &directory, broker)?;
    }
    if let Some(path) = previous {
        rtk_store::inherit_progress(path, &records)
            .map_err(|e| progress_error(&directory, path, e))?;
    }
    if (origin.exists() || directory.join("generation").exists())
        && !records.join("primary").exists()
    {
        note!(
            Warn,
            Step::Storage,
            "the record of this server's progress is missing, so nothing shows whether its state was set back; stop the original, and if anything may be missing start once with --restored",
            development_detail = records.display().to_string()
        );
    }
    Ok(Personal {
        records,
        _held: held,
        _identity: identity,
    })
}
/// A service manager can restart the server before the previous children have finished
/// shutting down. Only startup waits for them. A move must still refuse a live server.
pub async fn hold_for_start(directory: &Path) -> io::Result<Option<Held>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let held = hold(directory)?;
        if held.is_some() || tokio::time::Instant::now() >= deadline {
            return Ok(held);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
