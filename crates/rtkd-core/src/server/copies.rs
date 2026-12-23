//! Copies of a server, and the one that is no copy (PRD §17.5, §19): what a server directory is,
//! backing it up, moving it with a final backup, and restoring either.
//!
//! [`rtk_broker::place`] says what a claim is. A server has one in `broker/` and one in `operator/`,
//! because either could be copied alone: a second broker would serve what the first one revoked
//! since, and a second operator's daemon would answer for the organization with what it knew then.
use super::{Layout, upkeep::WITNESSED};
use crate::{Error, Result, ops::domain};
use rtk_broker::place::{self, Copied, Held, Move};
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// In a final backup: which one it is, and where it was restored.
const FINAL: &str = "final";
/// In a directory that is still being made from a server that nothing else holds whole any more.
const UNFINISHED: &str = "unfinished";
const RUNNING: &str = "this server is running: stop it first";

#[derive(Serialize, Deserialize)]
struct Final {
    id: String,
    /// The server directory it became. Restored again, it is a copy.
    into: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct Unfinished {
    id: String,
    /// What it is made from.
    from: PathBuf,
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
pub struct Lock(
    #[allow(dead_code)] std::fs::File,
    #[allow(dead_code)] Vec<Held>,
);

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
    fn lock_whole(&self) -> Result<Lock> {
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
        let named = config.state.dir.canonicalize().ok();
        if named == Some(self.broker().canonicalize()?) {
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
    let state = state.canonicalize()?;
    let layout = Layout::new(state.parent().unwrap_or(&state))?;
    let refused = |context| Err(Error::refused(Outcome::PolicyDenied, context));
    match layout.standing()? {
        Standing::Whole => Ok(true),
        Standing::Moved(moved) => {
            tracing::error!(to = %moved.to.display(), "this server was moved by a final backup");
            refused(
                "this server was moved by a final backup: its operator is where that was restored",
            )
        }
        Standing::Copy(why) => {
            tracing::error!(%why, "this is a copy of a server's operator");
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
pub const WAY_BACK: &str = "If you changed the disk or the machine yourself, the old disk is still the server while it exists: put it back into its machine, start the server there, stop it, and move it with `rtkd server backup --final` and `rtkd server restore`. Without the old disk this stays closed: set up a new server and invite everybody again.";

fn read<T: serde::de::DeserializeOwned>(path: PathBuf) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn put(directory: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    let text = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    crate::connection::replace(directory, name, &text)
}

/// Make room for `partial`, but never at the price of the last whole server.
fn clear(partial: &Path, dispensable: impl FnOnce(&Unfinished) -> bool) -> Result<()> {
    if !partial.try_exists()? {
        return Ok(());
    }
    if partial.join(UNFINISHED).try_exists()?
        && !read(partial.join(UNFINISHED)).is_some_and(|unfinished| dispensable(&unfinished))
    {
        tracing::error!(directory = %partial.display(), "this may be the only whole copy of a server");
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "beside the new directory lies one that ends in .partial, from another move of a server that was interrupted: finish that one with the command that began it",
        ));
    }
    std::fs::remove_dir_all(partial)?;
    Ok(())
}

/// Give the finished `partial` its name.
fn publish(partial: &Path, target: &Path) -> Result<()> {
    std::fs::rename(partial, target)?;
    if let Some(parent) = target.parent() {
        rtk_crypto::private_fs::sync_directory(parent)?;
    }
    // It says nothing any more once the directory has its name.
    let _ = std::fs::remove_file(target.join(UNFINISHED));
    Ok(())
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
    let partial = target.with_extension("partial");
    let standing = layout.standing()?;
    let whole = standing == Standing::Whole;
    let id = match standing {
        Standing::Moved(moved)
            if last
                && moved.to == target
                && read(partial.join(UNFINISHED))
                    .is_some_and(|unfinished: Unfinished| unfinished.id == moved.id) =>
        {
            Some(moved.id)
        }
        Standing::Moved(moved) => {
            tracing::error!(to = %moved.to.display(), "this server was moved");
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "this server was moved by a final backup; run it where that was restored",
            ));
        }
        Standing::Copy(why) if last => {
            tracing::error!(%why, "this is a copy of a server");
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "this is a copy of a server and may miss what happened since, so it cannot be moved as the whole one: `rtkd server check` says what it is",
            ));
        }
        _ => None,
    };
    let id = match id {
        Some(id) => id,
        None => {
            if target.try_exists()? {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "the backup needs a new directory",
                ));
            }
            // While this server is whole, what it left there is no loss.
            clear(&partial, |unfinished| {
                whole && unfinished.from == layout.root
            })?;
            // First of all: nothing in it may start as the server before it is one.
            rtk_ipc::ensure_secure_socket_dir(&partial)?;
            Layout::new(&partial)?.declare_copy()?;
            let without: &[_] = match last {
                true => &[FINAL, UNFINISHED],
                false => &[FINAL, UNFINISHED, WITNESSED],
            };
            copy(&layout.root, &partial, without)?;
            let mut random = [0; 16];
            rtk_crypto::rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut random);
            data_encoding::HEXLOWER.encode(&random)
        }
    };
    if last {
        let unfinished = Unfinished {
            id: id.clone(),
            from: layout.root.clone(),
        };
        put(&partial, UNFINISHED, &unfinished)?;
        let moved = Move {
            to: target.clone(),
            id: id.clone(),
        };
        for part in [layout.broker(), layout.operator()] {
            place::declare_moved(&part, &moved)?;
        }
        rtk_env::failpoint!("server.backup.moved").map_err(domain)?;
        put(&partial, FINAL, &Final { id, into: None })?;
    }
    publish(&partial, &target)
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

/// Copy what `from` holds, `without` some of its own entries.
fn copy(from: &Path, to: &Path, without: &[&str]) -> Result<()> {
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
        if without.contains(&&*text) {
            continue;
        }
        // The new directory already says what it is.
        if text == place::CLAIM && target.try_exists()? {
            continue;
        }
        if kind.is_dir() {
            copy(&source, &target, &[])?;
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
fn copy_database(from: &Path, to: &Path) -> Result<()> {
    let failed = |error: rusqlite::Error| {
        tracing::error!(%error, "a database could not be copied");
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
    if layout.root.try_exists()? {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the server needs a new directory",
        ));
    }
    let partial = layout.root.with_extension("partial");
    // One that cannot be read may have been used, so it makes a copy.
    let last: Option<Final> = read(source.root.join(FINAL));
    let unfinished: Option<Unfinished> = read(partial.join(UNFINISHED));
    let begun = match (&last, &unfinished) {
        (Some(last), Some(unfinished)) => {
            last.id == unfinished.id && last.into.as_ref() == Some(&layout.root)
        }
        _ => false,
    };
    let restored = if begun {
        Restored::Whole
    } else {
        // Of an unused backup everything is still there.
        clear(&partial, |unfinished| {
            last.as_ref()
                .is_some_and(|last| last.id == unfinished.id && last.into.is_none())
        })?;
        rtk_ipc::ensure_secure_socket_dir(&partial)?;
        Layout::new(&partial)?.declare_copy()?;
        fill(&source, &partial, layout, witnessed)?;
        match last.filter(|last| last.into.is_none()) {
            None => Restored::Copy,
            Some(last) => {
                // Before the backup is used up: what fails here leaves it whole.
                let machine = rtk_crypto::MachineId::detect().map_err(domain)?;
                bind_keys(&partial.join("operator"), &machine)?;
                let unfinished = Unfinished {
                    id: last.id.clone(),
                    from: source.root.clone(),
                };
                put(&partial, UNFINISHED, &unfinished)?;
                let used = Final {
                    id: last.id,
                    into: Some(layout.root.clone()),
                };
                match put(&source.root, FINAL, &used) {
                    Ok(()) => Restored::Whole,
                    Err(_) => {
                        std::fs::remove_file(partial.join(UNFINISHED))?;
                        Restored::Unmarked
                    }
                }
            }
        }
    };
    if restored == Restored::Whole {
        rtk_env::failpoint!("server.restore.used").map_err(domain)?;
        let parent = partial.parent().unwrap_or(&partial).canonicalize()?;
        let root = parent.join(layout.root.file_name().unwrap_or_default());
        for part in ["broker", "operator"] {
            place::claim(&partial.join(part), &root.join(part))?;
            take_along(&partial.join(part), &root.join(part))?;
        }
    }
    publish(&partial, &layout.root)?;
    Ok(restored)
}

/// Copy a backup into `partial` and have its configuration name the directory it becomes.
fn fill(source: &Layout, partial: &Path, layout: &Layout, witnessed: Option<&Path>) -> Result<()> {
    copy(&source.root, partial, &[FINAL, UNFINISHED])?;
    if let Some(witnessed) = witnessed {
        copy(witnessed, &partial.join(WITNESSED), &[])?;
    }
    let witnessing = partial.join("broker/witnessing.rce");
    if witnessing.try_exists()? {
        let mut value: rtk_broker::witnessing::JournalWitnessing =
            rtk_codec::from_slice(&std::fs::read(&witnessing)?).map_err(domain)?;
        value.retained_heads = layout.root.join(WITNESSED).join("heads.rce");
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
fn take_along(directory: &Path, becomes: &Path) -> Result<()> {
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

/// Bind every key file below `directory` to `machine`. The backup holds what unlocks each of them, so
/// this gives nobody a key they did not have; the binding tells a move from a stray copy.
fn bind_keys(directory: &Path, machine: &rtk_crypto::MachineId) -> Result<()> {
    let unlock = directory.join("machine.key");
    if unlock.try_exists()? {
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
