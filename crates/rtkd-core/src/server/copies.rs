//! Copies of a server, and the one that is no copy (PRD §17.5, §19): what a server directory is,
//! backing it up, moving it with a final backup, and restoring either.
//!
//! [`rtk_broker::place`] says what a claim is. A server has one in `broker/` and one in `operator/`,
//! because either could be copied alone: a second broker would serve what the first one revoked
//! since, and a second operator's daemon would answer for the organization with what it knew then.
use super::{Layout, upkeep::WITNESSED};
use crate::{Error, Result, ops::domain};
use rtk_broker::place::{self, Copied, Held, Move};
use rtk_crypto::private_fs::canonical;
use rtk_env::log::{Step, note};
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// In a final backup that nobody restored: which one it is.
const FINAL: &str = "final";
/// What that file is called once a restore took it, before the restore's own ID.
const USED: &str = "used-";
/// In a directory that a backup or a restore is still making: which one makes it.
const UNFINISHED: &str = "unfinished";
pub(super) const RUNNING: &str = "this server is running: stop it first";

#[derive(Serialize, Deserialize)]
struct Final {
    id: String,
}

#[derive(Serialize, Deserialize)]
struct Unfinished {
    id: String,
    from: PathBuf,
    to: PathBuf,
    /// The final backup it is made from, by that one's ID.
    of: Option<String>,
    /// It becomes a final backup, which it is only once it is marked as one.
    last: bool,
    /// It holds everything, so a final backup or a restore of one may be the only whole server.
    ready: bool,
}

/// What a server directory is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Standing {
    /// The server itself.
    Whole,
    Copy(Copied),
    Moved(Move),
}

/// Held by whatever runs or moves the server, so that neither happens twice at once.
pub struct Lock(#[allow(dead_code)] std::fs::File, Vec<Held>);

impl Lock {
    /// The hold on the broker's directory, where the whole server was taken.
    pub(super) fn broker(&self) -> Result<&Held> {
        self.1
            .first()
            .ok_or_else(|| Error::refused(Outcome::PolicyDenied, RUNNING))
    }
}

impl Layout {
    /// Take the server for this process, or say that something else has it. Its broker and its
    /// operator's daemon take their own parts.
    pub fn lock(&self) -> Result<Lock> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("lock"))?;
        file.try_lock()
            .map_err(|_| Error::refused(Outcome::PolicyDenied, RUNNING))?;
        Ok(Lock(file, Vec::new()))
    }

    /// Take all of it, also from a broker or a daemon that somebody started by itself.
    /// The broker's directory comes first ([`Lock::broker`]).
    pub(super) fn lock_whole(&self) -> Result<Lock> {
        let mut lock = self.lock()?;
        for part in [self.broker(), self.operator()] {
            let held = place::hold(&part)?;
            lock.1
                .push(held.ok_or_else(|| Error::refused(Outcome::PolicyDenied, RUNNING))?);
        }
        Ok(lock)
    }

    /// What this directory is, by the claims of both its parts.
    pub fn standing(&self) -> Result<Standing> {
        let mut copied = None;
        for part in [self.broker(), self.operator()] {
            match place::standing(&part)? {
                place::Standing::Here => {}
                place::Standing::Moved(moved) => return Ok(Standing::Moved(moved)),
                place::Standing::Copy(why) => copied = copied.or(Some(why)),
                place::Standing::Unclaimed => copied = copied.or(Some(Copied::Unknown)),
            }
        }
        Ok(copied.map_or(Standing::Whole, Standing::Copy))
    }

    /// Refuse a directory whose `broker.toml` runs the broker of another one, as it does in a copy
    /// that no command made.
    pub fn require_own_broker(&self) -> Result<()> {
        let config =
            rtk_broker::BrokerConfig::load(&self.broker_configuration()).map_err(domain)?;
        let named = canonical(&config.state.dir).ok();
        if named == Some(canonical(self.broker())?) {
            return Ok(());
        }
        Err(Error::refused(
            Outcome::PolicyDenied,
            "broker.toml names the broker of another directory ([state] dir), so this one was copied or renamed: put it back where it was, or make a server from a backup with `rtkd server restore`",
        ))
    }

    fn declare_copy(&self) -> Result<()> {
        for part in [self.broker(), self.operator()] {
            rtk_ipc::ensure_secure_socket_dir(&part)?;
            place::declare_copy(&part)?;
        }
        Ok(())
    }
}

/// Refuse to act as an organization's operator from anything but the server itself. `state` is the
/// state directory of a daemon; one that belongs to no server passes. Returns whether it does.
pub fn require_original(state: &Path) -> Result<bool> {
    if place::standing(state)? == place::Standing::Unclaimed {
        return Ok(false);
    }
    let state = canonical(state)?;
    let layout = Layout::new(state.parent().unwrap_or(&state))?;
    let refused = |context| Err(Error::refused(Outcome::PolicyDenied, context));
    match layout.standing()? {
        Standing::Whole => Ok(true),
        Standing::Moved(moved) => {
            note!(
                Error,
                Step::Policy,
                "this server was moved by a final backup and does not start here",
                development_detail = moved.to.display().to_string()
            );
            refused(
                "this server was moved by a final backup: its operator is where that was restored",
            )
        }
        Standing::Copy(why) => {
            note!(
                Error,
                Step::Policy,
                "this is a copy of a server's operator and does not start",
                development_detail = why.to_string()
            );
            refused(
                "this is a copy of a server's operator, and a second one would act for the organization with what it knew when it was copied: run the server itself",
            )
        }
    }
}

/// [`require_original`] for the daemon itself, which then has the state alone until it ends.
pub fn hold_operator(state: &Path) -> Result<Option<Held>> {
    if !require_original(state)? {
        return Ok(None);
    }
    match place::hold(state)? {
        // A final backup may have ended meanwhile.
        Some(held) => require_original(state).map(|_| Some(held)),
        None => Err(Error::refused(
            Outcome::PolicyDenied,
            "the operator's daemon of this server is already running",
        )),
    }
}

/// What can still be done for a server that was closed because its disk or its machine changed.
pub const WAY_BACK: &str = "If you changed the disk or the machine yourself, the old disk is still the server while it exists: put it back into its machine, start the server there, stop it, and move it with `rtkd server backup --final` and `rtkd server restore`. Without the old disk, `rtkd server resume --dir DIR --original-is-gone` says what may be missing and goes on once you accept that.";

/// The same for a server whose journals are in an object store.
pub const GOES_ON: &str = "If the original is gone for good, `rtkd server resume` makes this copy the server, once the journals in the object store show that nothing is missing.";

fn read<T: serde::de::DeserializeOwned>(path: PathBuf) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn put(directory: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    let text = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    crate::connection::replace(directory, name, &text)
}

fn new_id() -> String {
    let mut random = [0; 16];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut random);
    data_encoding::HEXLOWER.encode(&random)
}

/// The right to make one new directory, held in a file beside it until that has its name.
struct Working {
    #[cfg_attr(not(unix), allow(dead_code))]
    path: PathBuf,
    #[allow(dead_code)]
    file: std::fs::File,
}
impl Working {
    fn take(path: PathBuf) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)?;
        if file.metadata()?.len() != 0 {
            return Err(in_the_way(&path));
        }
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut held = file.try_lock().is_ok();
        // Whoever held it before may have removed it since, and then it keeps nobody else out.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let locked = file.metadata()?;
            held &= std::fs::metadata(&path)
                .is_ok_and(|now| (now.dev(), now.ino()) == (locked.dev(), locked.ino()));
        }
        if held {
            Ok(Self { path, file })
        } else {
            Err(Error::refused(
                Outcome::PolicyDenied,
                "another backup or restore is making this directory now",
            ))
        }
    }
}
#[cfg(unix)]
impl Drop for Working {
    fn drop(&mut self) {
        // Still locked. Elsewhere it stays, empty, because nothing there shows that it was replaced.
        let _ = std::fs::remove_file(&self.path);
    }
}

fn in_the_way(path: &Path) -> Error {
    note!(
        Error,
        Step::Storage,
        "what lies in the way of a new directory may be nowhere else, so it stays",
        development_detail = path.display().to_string()
    );
    Error::refused(
        Outcome::PolicyDenied,
        "beside the new directory lies something of the same name with .partial after it, and this command did not make it: finish what began it, or move it away",
    )
}

/// `path` with `end` after its name.
fn beside(path: &Path, end: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(end);
    name.into()
}

/// The directory beside a new one in which that is made, so that nobody finds half of it. It is
/// taken over or removed only if it says that the same command made it, and nothing works on it.
struct Staging {
    path: PathBuf,
    made: Unfinished,
    working: Working,
}

impl Staging {
    fn new(from: &Path, to: &Path, of: Option<String>) -> Result<Self> {
        let refused = |context| Err(Error::refused(Outcome::PolicyDenied, context));
        let (Some(parent), Some(_)) = (to.parent(), to.file_name()) else {
            return refused("the new directory needs a name");
        };
        std::fs::create_dir_all(parent)?;
        if parent.canonicalize()?.starts_with(from.canonicalize()?) {
            return refused("the new directory cannot be inside the one it is copied from");
        }
        let path = beside(to, ".partial");
        let working = Working::take(beside(&path, ".lock"))?;
        if to.try_exists()? {
            return refused("this needs a new directory, and that one exists");
        }
        Ok(Self {
            path,
            made: Unfinished {
                id: new_id(),
                from: from.to_owned(),
                to: to.to_owned(),
                of,
                last: false,
                ready: false,
            },
            working,
        })
    }

    /// What an interrupted run of the same command left, if there is anything.
    fn left(&self) -> Result<Option<Unfinished>> {
        if !self.path.try_exists()? {
            return Ok(None);
        }
        let left: Option<Unfinished> = read(self.path.join(UNFINISHED));
        match left {
            Some(left)
                if left.from == self.made.from
                    && left.to == self.made.to
                    && left.of == self.made.of =>
            {
                Ok(Some(left))
            }
            // An empty directory is all that can be left of one that was being removed.
            None if std::fs::remove_dir(&self.path).is_ok() => Ok(None),
            _ => Err(in_the_way(&self.path)),
        }
    }

    /// Remove it. What says whose it is goes last, so that the same command can finish this too.
    fn discard(&self) -> Result<()> {
        for entry in std::fs::read_dir(&self.path)? {
            let entry = entry?;
            if entry.file_name() == UNFINISHED {
                continue;
            }
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(entry.path())?;
            } else {
                std::fs::remove_file(entry.path())?;
            }
        }
        std::fs::remove_file(self.path.join(UNFINISHED))?;
        Ok(std::fs::remove_dir(&self.path)?)
    }

    /// Make the directory anew, in place of what [`Self::left`] found.
    fn begin(&self, left: Option<Unfinished>) -> Result<()> {
        if left.is_some() {
            self.discard()?;
        }
        // It has its name only once it says whose it is.
        let new = beside(&self.path, &format!(".{}", self.made.id));
        std::fs::create_dir(&new)?;
        #[cfg(windows)]
        rtk_crypto::private_fs::restrict_empty_directory(&new)?;
        rtk_ipc::ensure_secure_socket_dir(&new)?;
        put(&new, UNFINISHED, &self.made)?;
        std::fs::rename(&new, &self.path)?;
        // First of all: nothing in it may start as the server before it is one.
        Layout::new(&self.path)?.declare_copy()
    }

    /// It holds everything from here on.
    fn ready(&mut self) -> Result<()> {
        self.made.ready = true;
        put(&self.path, UNFINISHED, &self.made)
    }

    /// Give the finished directory its name. The caller still holds the right to make it.
    fn publish(mut self) -> Result<Working> {
        if !self.made.ready {
            self.ready()?;
        }
        std::fs::rename(&self.path, &self.made.to)?;
        if let Some(parent) = self.made.to.parent() {
            rtk_crypto::private_fs::sync_directory(parent)?;
        }
        Ok(self.working)
    }
}

/// Say that the backup in `directory` is final. Only once it has its name, because a restore may use
/// it up from here on; and never a second time, because then it could be used up twice.
fn mark_final(directory: &Path, id: &str) -> Result<()> {
    if !is_marked(directory)? {
        put(directory, FINAL, &Final { id: id.to_owned() })?;
    }
    finished(directory);
    Ok(())
}

/// A finished directory says nothing about its making any more.
fn finished(directory: &Path) {
    let _ = std::fs::remove_file(directory.join(UNFINISHED));
}

/// Whether `directory` was ever marked as a final backup, used or not.
fn is_marked(directory: &Path) -> Result<bool> {
    for entry in std::fs::read_dir(directory)? {
        let name = entry?.file_name();
        if name == FINAL || name.to_string_lossy().starts_with(USED) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Refuse a backup that is still being made, or was cut off: the command that began it would go on
/// from it, beside what was restored.
fn require_finished(backup: &Path) -> Result<()> {
    let made = backup.join(UNFINISHED);
    if !made.try_exists()? {
        return Ok(());
    }
    // By what it says and not by its name, which somebody may have changed.
    let finished = match read(made) {
        Some(Unfinished { last: true, .. }) => is_marked(backup)?,
        Some(Unfinished { ready, .. }) => ready,
        None => false,
    };
    if !finished {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this backup is not finished: type the `rtkd server backup` command that began it again",
        ));
    }
    Ok(())
}

/// The ID of the final backup in `directory`, used or not.
fn final_id(directory: &Path) -> Result<Option<String>> {
    for entry in std::fs::read_dir(directory)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        if (name == FINAL || name.starts_with(USED))
            && let Some(Final { id }) = read(directory.join(&*name))
        {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// Copy the server to the new directory `target`. `last` moves it instead: it has to be stopped,
/// and never runs here again. The same call finishes a move that was interrupted.
///
/// The primary database is copied before the journals. A journal is the commit point (§19), so a
/// copy whose journals are the newer part is one the broker completes at its next start.
pub fn back_up(layout: &Layout, target: &Path, last: bool) -> Result<()> {
    layout.require()?;
    require_whole(layout)?;
    let _lock = last.then(|| layout.lock_whole()).transpose()?;
    let target = std::path::absolute(target)?;
    let standing = layout.standing()?;
    let moved = match &standing {
        Standing::Moved(moved) if last && moved.to == target => {
            // Cut off after the backup had its name.
            if read(target.join(UNFINISHED)).is_some_and(|made: Unfinished| made.id == moved.id) {
                return mark_final(&target, &moved.id);
            }
            if target.try_exists()? {
                return Err(moved_away(moved));
            }
            Some(moved)
        }
        Standing::Moved(moved) => return Err(moved_away(moved)),
        Standing::Copy(why) if last => {
            note!(
                Error,
                Step::Policy,
                "a copy of a server cannot be moved as the whole one",
                development_detail = why.to_string()
            );
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "this is a copy of a server and may miss what happened since, so it cannot be moved as the whole one: `rtkd server check` says what it is",
            ));
        }
        Standing::Copy(_) | Standing::Whole => None,
    };
    let mut staging = Staging::new(&layout.root, &target, None)?;
    staging.made.last = last;
    let left = staging.left()?;
    match (moved, left) {
        (Some(moved), Some(left)) if left.ready && left.id == moved.id => staging.made = left,
        (Some(moved), _) => return Err(moved_away(moved)),
        // What was taken from a server that stands here no more is nowhere else.
        (None, Some(left)) if left.last && left.ready && standing != Standing::Whole => {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "beside the new directory lies the server that stood here before, from a final backup that was interrupted: move that directory away first",
            ));
        }
        (None, left) => {
            staging.begin(left)?;
            let without: &[_] = match last {
                true => &[],
                false => &[WITNESSED],
            };
            copy_server(&layout.root, &staging.path, without, !last)?;
            rtk_env::failpoint!("server.backup.copied").map_err(domain)?;
        }
    }
    if last {
        staging.ready()?;
        rtk_env::failpoint!("server.backup.ready").map_err(domain)?;
        let moved = Move {
            to: target.clone(),
            id: staging.made.id.clone(),
        };
        for part in [layout.broker(), layout.operator()] {
            place::declare_moved(&part, &moved)?;
        }
        rtk_env::failpoint!("server.backup.moved").map_err(domain)?;
        let _working = staging.publish()?;
        rtk_env::failpoint!("server.backup.published").map_err(domain)?;
        mark_final(&moved.to, &moved.id)
    } else {
        let _working = staging.publish()?;
        finished(&target);
        Ok(())
    }
}

fn moved_away(moved: &Move) -> Error {
    note!(
        Error,
        Step::Policy,
        "this server was moved by a final backup",
        development_detail = moved.to.display().to_string()
    );
    Error::refused(
        Outcome::PolicyDenied,
        "this server was moved by a final backup; run it where that was restored",
    )
}

/// Refuse to copy a server whose database is not in its directory: the copy would look complete.
/// Journals on another machine belong there, outside every backup (§19).
fn require_whole(layout: &Layout) -> Result<()> {
    use rtk_broker::config::{JournalTarget, StoreConfig};
    let config = rtk_broker::BrokerConfig::load(&layout.broker_configuration()).map_err(domain)?;
    let mut files = Vec::new();
    for journal in [&config.journal.authority, &config.journal.evidence] {
        if let Some(JournalTarget::Sqlite { path }) = journal {
            files.push(path);
        }
    }
    let copied = match &config.store {
        StoreConfig::Sqlite { path, spaces } => {
            files.push(path);
            files.extend(spaces.iter().filter_map(|space| space.database.as_ref()));
            true
        }
        StoreConfig::Postgres { .. } => false,
    };
    let broker = layout.broker();
    if copied
        && files
            .iter()
            .all(|path| config.state_path(path).parent() == Some(broker.as_path()))
    {
        return Ok(());
    }
    Err(Error::refused(
        Outcome::PolicyDenied,
        "broker.toml keeps a database outside this directory, and this command copies only what is in it: back that one up with its own tools",
    ))
}

/// Copy a server or a backup, without what it says about its own making.
fn copy_server(from: &Path, to: &Path, without: &[&str], backup: bool) -> Result<()> {
    // The active rotation is needed across a final move. Keeping it in a
    // routine backup would undo key retirement (§7.9).
    let keys = backup.then(|| from.join("broker/blobs/keys"));
    copy(from, to, keys.as_deref(), &|name| {
        matches!(name, FINAL | UNFINISHED) || name.starts_with(USED) || without.contains(&name)
    })
}

/// Copy what `from` holds, `without` some of its own entries.
fn copy(from: &Path, to: &Path, omit: Option<&Path>, without: &dyn Fn(&str) -> bool) -> Result<()> {
    rtk_ipc::ensure_secure_socket_dir(to)?;
    let mut entries = std::fs::read_dir(from)?.collect::<std::io::Result<Vec<_>>>()?;
    let rank = |name: &str| match name {
        "primary.db" => 0,
        "authority.db" | "evidence.db" => 1,
        _ => 2,
    };
    entries.sort_by_key(|entry| {
        let name = entry.file_name().to_string_lossy().into_owned();
        (rank(&name), name)
    });
    for entry in entries {
        let name = entry.file_name();
        let text = name.to_string_lossy();
        let kind = entry.file_type()?;
        let (source, target) = (entry.path(), to.join(&name));
        // The reports describe a particular restore, never a later copy of the server.
        if omit == Some(source.as_path())
            || without(&text)
            || (from.ends_with("broker")
                && matches!(
                    &*text,
                    rtk_broker::mirror::RETURN_REPORT | rtk_broker::mirror::GAP_REPORT
                ))
        {
            continue;
        }
        // The new directory already says what it is.
        if text == place::CLAIM && target.try_exists()? {
            continue;
        }
        if kind.is_dir() {
            copy(&source, &target, omit, &|_| false)?;
        } else if !kind.is_file()
            || ["-wal", "-shm", "-journal", ".init-lock"]
                .iter()
                .any(|end| text.ends_with(end))
            || matches!(&*text, "lock" | place::LOCK | "local-api.token")
        {
            // Sockets, what SQLite keeps beside an open database, and what only a running
            // process needs.
        } else if text.ends_with(".db") {
            copy_database(&source, &target)?;
        } else {
            let mut input = std::fs::File::open(&source)?;
            let mut output = rtk_crypto::private_fs::create(&target)?;
            std::io::copy(&mut input, &mut output)?;
            output.sync_all()?;
        }
    }
    rtk_crypto::private_fs::sync_directory(to)?;
    Ok(())
}

/// One transaction's view of a database that may be in use.
pub(super) fn copy_database(from: &Path, to: &Path) -> Result<()> {
    let failed = |error: rusqlite::Error| {
        note!(
            Error,
            Step::Storage,
            "a database could not be copied",
            outcome = Outcome::Failed,
            development_detail = rtk_env::log::causes(&error)
        );
        Error::refused(Outcome::Failed, "database copy")
    };
    let path = to
        .to_str()
        .ok_or_else(|| Error::malformed("path is not UTF-8"))?;
    drop(rtk_crypto::private_fs::create(to)?);
    let database = rusqlite::Connection::open(from).map_err(failed)?;
    database
        .busy_timeout(std::time::Duration::from_secs(30))
        .map_err(failed)?;
    // An empty target file is allowed, and keeps the permissions it was made with.
    database.execute("VACUUM INTO ?1", [path]).map_err(failed)?;
    std::fs::File::open(to)?.sync_all()?;
    Ok(())
}

/// What a restored directory is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restored {
    /// The whole server, from a final backup nobody restored before. It serves at once.
    Whole,
    /// A copy that may miss what happened after it was made, revocations included. Its broker lets
    /// members read and serves only if it can prove its journals complete.
    Copy,
    /// From a final backup that could not be marked as used, so it counts as a copy: whoever kept it
    /// could restore it again later, over everything that happened since.
    Unmarked,
}

/// Put a backup into the new directory `layout` describes. A final one is used up by that, and the
/// same call finishes it when it was interrupted.
/// `witnessed` holds the heads the witnesses signed last, for a server that has witnesses.
pub fn restore(backup: &Path, layout: &Layout, witnessed: Option<&Path>) -> Result<Restored> {
    let source = Layout::new(backup)?;
    source.require()?;
    layout.require_short()?;
    require_finished(&source.root)?;
    // Before taking a final backup or writing a destination. The configuration
    // still names the original server. Only inspect the files in this backup.
    crate::endpoint::EndpointRuntime::check_layout(&source.operator())?;
    let config = rtk_broker::BrokerConfig::load(&source.broker_configuration()).map_err(domain)?;
    if let rtk_broker::config::StoreConfig::Sqlite { path, spaces } = &config.store {
        for file in std::iter::once(path).chain(spaces.iter().filter_map(|s| s.database.as_ref())) {
            let name = file
                .file_name()
                .ok_or_else(|| Error::malformed("primary filename"))?;
            rtk_store::SqlitePrimaryStore::check_layout(&source.broker().join(name))
                .map_err(domain)?;
        }
    }
    for journal in [&config.journal.authority, &config.journal.evidence] {
        if let Some(rtk_broker::config::JournalTarget::Sqlite { path }) = journal {
            let name = path
                .file_name()
                .ok_or_else(|| Error::malformed("journal filename"))?;
            rtk_store::SqliteJournalStore::check_layout(&source.broker().join(name))
                .map_err(domain)?;
        }
    }
    let id = final_id(&source.root)?;
    let mut staging = Staging::new(&source.root, &layout.root, id)?;
    let taken = |by: &Unfinished| source.root.join(format!("{USED}{}", by.id));
    let left = staging.left()?;
    let begun = match &left {
        Some(left) => left.ready && taken(left).try_exists()?,
        None => false,
    };
    let restored = match left {
        Some(left) if begun => {
            staging.made = left;
            Restored::Whole
        }
        // Whatever is left of it, the backup still has: this restore did not take it.
        left => {
            staging.begin(left)?;
            fill(&source, &staging.path, layout, witnessed)?;
            let unused = source.root.join(FINAL);
            if unused.try_exists()? && staging.made.of.is_some() {
                // Before the backup is used up: what fails here leaves it whole.
                let machine = rtk_crypto::MachineId::detect().map_err(domain)?;
                bind_keys(&staging.path.join("operator"), &machine)?;
                staging.ready()?;
                rtk_env::failpoint!("server.restore.ready").map_err(domain)?;
                // One rename wins, also among several restores at once.
                let taking = std::fs::rename(&unused, taken(&staging.made));
                // What it says is no proof: an error can follow a rename that was carried out.
                if taken(&staging.made).try_exists()? {
                    rtk_crypto::private_fs::sync_directory(&source.root)?;
                    Restored::Whole
                } else if unused.try_exists()? {
                    note!(
                        Error,
                        Step::Storage,
                        "the backup cannot be marked as used",
                        os_error = taking
                            .as_ref()
                            .err()
                            .and_then(std::io::Error::raw_os_error)
                            .unwrap_or_default()
                    );
                    Restored::Unmarked
                } else {
                    Restored::Copy
                }
            } else {
                Restored::Copy
            }
        }
    };
    if restored == Restored::Whole {
        rtk_env::failpoint!("server.restore.used").map_err(domain)?;
        let parent = staging
            .path
            .parent()
            .unwrap_or(&staging.path)
            .canonicalize()?;
        let root = parent.join(layout.root.file_name().unwrap_or_default());
        for part in ["broker", "operator"] {
            place::claim(&staging.path.join(part), &root.join(part))?;
            take_along(&staging.path.join(part), &root.join(part))?;
        }
    }
    let _working = staging.publish()?;
    finished(&layout.root);
    Ok(restored)
}

/// Copy a backup into `partial` and have its configuration name the directory it becomes.
fn fill(source: &Layout, partial: &Path, layout: &Layout, witnessed: Option<&Path>) -> Result<()> {
    copy_server(&source.root, partial, &[], false)?;
    if let Some(witnessed) = witnessed {
        copy(witnessed, &partial.join(WITNESSED), None, &|_| false)?;
    }
    super::journals::follow_witnesses(&Layout::new(partial)?)?;
    let witnessing = partial.join("broker/witnessing.rce");
    if witnessing.try_exists()? {
        let mut value: rtk_broker::witnessing::JournalWitnessing =
            rtk_codec::from_slice(&std::fs::read(&witnessing)?).map_err(domain)?;
        let heads = value.retained_heads.file_name().unwrap_or_default();
        value.retained_heads = layout.root.join(WITNESSED).join(heads);
        crate::connection::replace(
            &partial.join("broker"),
            "witnessing.rce",
            &rtk_codec::to_vec(&value).map_err(domain)?,
        )?;
        rtk_ipc::ensure_secure_socket_dir(partial.join(WITNESSED))?;
    }
    let configuration = partial.join("broker/broker.toml");
    let text = std::fs::read_to_string(&configuration)?;
    let old = rtk_broker::BrokerConfig::load(&configuration)
        .map_err(domain)?
        .state
        .dir;
    let (old, new) = (super::path_text(&old)?, super::path_text(&layout.broker())?);
    if text.matches(&format!("dir = {old}")).count() != 1 {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "broker.toml was rearranged: its [state] dir is not where it was written",
        ));
    }
    let text = text.replace(&format!("dir = {old}"), &format!("dir = {new}"));
    rtk_broker::BrokerConfig::parse(&text).map_err(domain)?;
    crate::connection::replace(&partial.join("broker"), "broker.toml", text.as_bytes())?;
    Ok(())
}

/// The brokers inside `directory` that claimed their places in the old server move with it.
pub(super) fn take_along(directory: &Path, becomes: &Path) -> Result<()> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let (inner, becomes) = (entry.path(), becomes.join(entry.file_name()));
            match place::standing(&inner)? {
                place::Standing::Copy(Copied::Declared | Copied::Unknown)
                | place::Standing::Moved(_)
                | place::Standing::Unclaimed => {}
                place::Standing::Here | place::Standing::Copy(_) => {
                    place::claim(&inner, &becomes)?;
                }
            }
            take_along(&inner, &becomes)?;
        }
    }
    Ok(())
}

/// Bind every key file below `directory` to `machine`. Passphrases travel separately.
pub(super) fn bind_keys(directory: &Path, machine: &rtk_crypto::MachineId) -> Result<()> {
    let unlock = directory.join("machine.key");
    if directory.file_name().is_some_and(|name| name == "endpoint")
        && directory.join("keys.rce").try_exists()?
    {
        rtk_crypto::FileKeyStore::rebind_device(&directory.join("keys.rce"), machine)
            .map_err(domain)?;
    } else if directory
        .file_name()
        .is_some_and(|name| name == "endpoint-keys")
        && directory.join("keys").try_exists()?
    {
        rtk_crypto::FileKeyStore::rebind_device(&directory.join("keys"), machine)
            .map_err(domain)?;
    } else if unlock.try_exists()? {
        let unlock = rtk_crypto::MachineKey::load_or_create(&unlock).map_err(domain)?;
        // A daemon and its custodian name theirs `keys.rce`, a gateway's custodian `keys`.
        for name in ["keys.rce", "keys"] {
            let file = directory.join(name);
            if file.try_exists()? {
                let unlock = rtk_crypto::Unlock::MachineKey(&unlock);
                rtk_crypto::FileKeyStore::rebind(&file, unlock, machine).map_err(domain)?;
            }
        }
    }
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            bind_keys(&entry.path(), machine)?;
        }
    }
    Ok(())
}
