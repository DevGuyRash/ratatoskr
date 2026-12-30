//! Where a server keeps its journals (PRD §19, §25 C3): on its own disk, or in an object store,
//! which is what lets it come back after the disk is lost. And the heads of those journals that the
//! witnesses signed, which show a restored server that nothing is missing.
use super::{Layout, private, upkeep::WITNESSED};
use crate::{Error, Result, connection::replace, ops::domain};
use rtk_broker::{
    config::{JournalConfig, ObjectStoreConfig},
    witnessing::JournalWitnessing,
};
use rtk_sdk::provision::Connection;
use rtk_types::{HasOutcome, Outcome};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// The store's credential, beside the broker's other secrets. The broker reads it for each request.
const CREDENTIALS: &str = "object-store.credentials";
const AUTHORITY: &str = "object-store-ca.pem";
/// The broker's file about its witnesses.
pub(super) const WITNESSING: &str = "witnessing.rce";
/// The first line about the journals, for each way to keep them.
pub(super) const SECTIONS: [&str; 2] = ["[journal.authority]", "[journal.object_store]"];

/// What a broker's own error says after `what`. It names settings and files and no secret.
pub(super) fn explained(what: &str, error: &rtk_broker::BrokerError) -> Error {
    Error::Explained {
        outcome: error.outcome(),
        reason: format!("{what}: {error}"),
    }
}

/// The journals of a new server.
pub(super) enum Journals {
    /// Beside the database.
    Local,
    ObjectStore(Box<ObjectStore>),
}

pub(super) struct ObjectStore {
    config: ObjectStoreConfig,
    credentials: Zeroizing<Vec<u8>>,
    authority: Option<String>,
}

impl Journals {
    /// Read the `[journal.object_store]` tables in `file`, and the credential they name. Relative
    /// paths in it start at its own directory.
    pub(super) fn read(file: Option<&Path>) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct File {
            journal: JournalConfig,
        }
        let Some(file) = file else {
            return Ok(Self::Local);
        };
        let file = std::path::absolute(file)?;
        let text = std::fs::read_to_string(&file)?;
        let parsed: File = toml::from_str(&text).map_err(|error| Error::Explained {
            outcome: Outcome::Malformed,
            // Without the excerpt that the full error shows.
            reason: format!("{}: {}", file.display(), error.message()),
        })?;
        let JournalConfig {
            authority: None,
            evidence: None,
            object_store: Some(mut config),
            witnessed_heads: None,
            witnessing: None,
        } = parsed.journal
        else {
            return Err(Error::refused(
                Outcome::Malformed,
                "the file for --journals has the [journal.object_store] tables and nothing else",
            ));
        };
        if config.key.is_some() {
            return Err(Error::refused(
                Outcome::Malformed,
                "leave `key` out of [journal.object_store]: this server derives it from broker.seed, which every backup holds",
            ));
        }
        let directory = file.parent().unwrap_or(Path::new(""));
        let credentials =
            rtk_broker::object_store_credentials(&directory.join(&config.credentials))
                .map_err(|error| explained("the file for --journals", &error))?;
        config.credentials = CREDENTIALS.into();
        let authority = match &config.ca {
            Some(path) => {
                let text = std::fs::read_to_string(directory.join(path))?;
                rtk_sdk::provision::certificate_from_pem(&text).map_err(domain)?;
                config.ca = Some(AUTHORITY.into());
                Some(text)
            }
            None => None,
        };
        Ok(Self::ObjectStore(Box::new(ObjectStore {
            config,
            credentials,
            authority,
        })))
    }

    /// Keep in `broker` what its configuration will name.
    pub(super) fn store(&self, broker: &Path) -> Result<()> {
        let Self::ObjectStore(store) = self else {
            return Ok(());
        };
        if let Some(authority) = &store.authority {
            replace(broker, AUTHORITY, authority.as_bytes())?;
        }
        replace_private(broker, CREDENTIALS, &store.credentials)
    }

    /// The lock in the store has to outlast every backup, so somebody has to say how long they stay.
    pub(super) fn check_backups(&self, declared: Option<u64>) -> Result<()> {
        if declared.is_some_and(|days| days > rtk_kt::StorageDeclaration::MAX_DAYS) {
            return Err(Error::malformed("backup retention in days"));
        }
        let Self::ObjectStore(store) = self else {
            return Ok(());
        };
        let limit = store.config.backup_retention_days();
        if declared.is_none_or(|days| days > limit) {
            return Err(Error::Explained {
                outcome: Outcome::Malformed,
                reason: format!(
                    "With journals in an object store, declare --backup-retention-days (at most {limit} for this lock)."
                ),
            });
        }
        Ok(())
    }

    pub(super) fn configuration(&self) -> Result<String> {
        let Self::ObjectStore(store) = self else {
            return Ok(
                "[journal.authority]\nbackend = \"sqlite\"\npath = \"authority.db\"\n\
                 \n[journal.evidence]\nbackend = \"sqlite\"\npath = \"evidence.db\"\n"
                    .into(),
            );
        };
        let failed = |_: toml::ser::Error| Error::malformed("object store tables");
        let mut own = toml::Table::try_from(&store.config).map_err(failed)?;
        let mut text = String::new();
        let resources = ["primary", "journal"].map(|name| (name, own.remove(name)));
        text.push_str(&format!("[journal.object_store]\n{own}"));
        for (name, table) in resources {
            if let Some(toml::Value::Table(table)) = table {
                text.push_str(&format!("\n[journal.object_store.{name}]\n{table}"));
            }
        }
        Ok(text)
    }
}

/// Move the journals of the stopped server in `layout` into the object store that `file` describes,
/// as `init --journals` would have put them there (§19, §25 C3). `days` is the declared retention
/// of backups, when the server has not declared it yet or another one holds from now on. Returns
/// how many entries of the authority and of the evidence journal the store now holds.
///
/// `broker.toml` changes last, in one step. Before that the server stands on its own journals, and
/// the command can be repeated.
pub async fn move_journals(layout: &Layout, file: &Path, days: Option<u64>) -> Result<[u64; 2]> {
    layout.require()?;
    if !matches!(layout.standing()?, super::Standing::Whole) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this is a copy of a server or one that moved away: only the server itself can move its journals",
        ));
    }
    let _lock = layout.lock()?;
    layout.require_own_broker()?;
    let _held = rtk_broker::place::hold(&layout.operator())?
        .ok_or_else(|| Error::refused(Outcome::PolicyDenied, super::copies::RUNNING))?;
    let journals = Journals::read(Some(file))?;
    let text = std::fs::read_to_string(layout.broker_configuration())?;
    let from = rtk_broker::BrokerConfig::parse(&text).map_err(domain)?;
    if from.journal.object_store.is_some() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the journals of this server are in an object store already",
        ));
    }
    let days = days.or(from.operator.backup_retention_days);
    journals.check_backups(days)?;
    let text = moved(&text, &journals, from.operator.backup_retention_days, days)?;
    let to = rtk_broker::BrokerConfig::parse(&text).map_err(domain)?;
    journals.store(&layout.broker())?;
    let counts = rtk_broker::move_journals(&from, &to)
        .await
        .map_err(|error| explained("the journals stay where they were", &error))?;
    rtk_env::failpoint!("server.journals.copied").map_err(domain)?;
    replace(&layout.broker(), "broker.toml", text.as_bytes())?;
    Ok(counts)
}

/// The broker's configuration with its journals in the store.
fn moved(
    text: &str,
    journals: &Journals,
    declared: Option<u64>,
    days: Option<u64>,
) -> Result<String> {
    let own = Journals::Local.configuration()?;
    let old = super::backups(declared);
    if text.matches(&own).count() != 1 || text.matches(&old).count() != 1 {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "broker.toml was rearranged: bring the two journal tables and backup_retention_days back to how `rtkd server init` wrote them and repeat this",
        ));
    }
    Ok(text
        .replace(&own, &journals.configuration()?)
        .replace(&old, &super::backups(days)))
}

/// Replace a secret of the server whole, readable by its account only.
pub(super) fn replace_private(directory: &Path, name: &str, contents: &[u8]) -> Result<()> {
    let fresh = directory.join(format!("{name}.new"));
    let _ = std::fs::remove_file(&fresh);
    private(&fresh, contents)?;
    std::fs::rename(&fresh, directory.join(name))?;
    Ok(())
}

impl Layout {
    /// The store that holds this server's journals, when they are not on its own disk.
    pub fn journal_store(&self) -> Result<Option<String>> {
        let config =
            rtk_broker::BrokerConfig::load(&self.broker_configuration()).map_err(domain)?;
        Ok(config.journal.object_store.map(|store| store.endpoint))
    }

    /// How this server's journals are witnessed, when they are.
    pub(super) fn witnessing(&self) -> Result<Option<JournalWitnessing>> {
        let file = self.broker().join(WITNESSING);
        if !file.try_exists()? {
            return Ok(None);
        }
        rtk_codec::from_slice(&std::fs::read(file)?)
            .map(Some)
            .map_err(domain)
    }

    /// Where the witnessed heads of a new server go, and the name of the log they are witnessed in.
    pub(super) fn first_log(&self, domain: &str) -> (String, PathBuf) {
        (
            format!("rtk.{domain}/journals/1"),
            self.root.join(WITNESSED).join("heads.rce"),
        )
    }
}

/// Name the file about the witnesses in the text of a broker's configuration that has none yet.
pub(super) fn name_witnessing(text: &str) -> Result<String> {
    let lines: Vec<_> = SECTIONS
        .into_iter()
        .filter(|line| text.contains(line))
        .collect();
    let line = lines.first().copied().unwrap_or_default();
    if lines.len() != 1
        || text.matches(line).count() != 1
        || text.lines().any(|line| line.trim() == "[journal]")
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "broker.toml was rearranged: add `witnessing = \"witnessing.rce\"` under [journal] yourself and repeat this",
        ));
    }
    Ok(text.replace(
        line,
        &format!("[journal]\nwitnessing = \"{WITNESSING}\"\n\n{line}"),
    ))
}

/// Bring a backup up to the witnesses whose heads lie beside it, over the changes that its own
/// server signed since (§7.6, §19).
pub(super) fn follow_witnesses(backup: &Layout) -> Result<()> {
    let held = backup.witnessing()?;
    let followed = rtk_broker::mirror::followed(
        &backup.broker(),
        &backup.root.join(WITNESSED),
        held.as_ref().map(|held| held.origin.as_str()),
    );
    let Some(change) = followed.map_err(|error| {
        explained(
            "the signed changes of the witnesses beside the heads",
            &error,
        )
    })?
    else {
        return Ok(());
    };
    let named = Connection::from_toml(&change.connection).map_err(domain)?;
    let mut connection = backup.read_connection()?;
    connection.kt.witnesses = named.kt.witnesses;
    connection.witness_routes = named.witness_routes;
    if held.is_none() {
        let text = std::fs::read_to_string(backup.broker_configuration())?;
        let text = name_witnessing(&text)?;
        replace(&backup.broker(), "broker.toml", text.as_bytes())?;
    }
    replace(
        &backup.broker(),
        WITNESSING,
        &rtk_codec::to_vec(&change.to).map_err(domain)?,
    )?;
    let text = connection.to_toml().map_err(domain)?;
    crate::connection::write(&backup.operator(), &connection)?;
    replace(&backup.root, super::CONNECTION, text.as_bytes())
}

/// The name and the file of the log that takes the place of the one in `old`. The audit log goes on
/// beside it. Its new anchors are witnessed with the first heads.
///
/// A witness never signs a log that is shorter than the one it signed before. The copy of the heads
/// that a server comes back with is always a little older, so it cannot go on with that log.
pub(super) fn next_log(old: &JournalWitnessing) -> Result<(String, PathBuf)> {
    let (name, number) = old
        .origin
        .rsplit_once('/')
        .and_then(|(name, number)| Some((name, number.parse::<u32>().ok()?.checked_add(1)?)))
        .ok_or_else(|| Error::malformed("the name of the journals' witnessed log"))?;
    let heads = old
        .retained_heads
        .with_file_name(format!("heads-{number}.rce"));
    let (audit, goes_on) = (
        old.retained_heads.with_extension("audit.db"),
        heads.with_extension("audit.db"),
    );
    // Left by a run that was cut off before anything named it.
    let _ = std::fs::remove_file(&goes_on);
    if audit.try_exists()? {
        super::copies::copy_database(&audit, &goes_on)?;
    }
    Ok((format!("{name}/{number}"), heads))
}

/// Copy what the witnesses signed last to `target`, a directory of its own, in place of the copy
/// that is there. The server may run.
pub fn copy_heads(layout: &Layout, target: &Path) -> Result<()> {
    layout.require()?;
    let refused = |context| Err(Error::refused(Outcome::PolicyDenied, context));
    let heads = match layout.witnessing()? {
        Some(witnessing) => witnessing.retained_heads,
        None => {
            return refused(
                "nobody witnesses this server's journals yet: `rtkd server witnesses` adds independent witnesses",
            );
        }
    };
    if !heads.try_exists()? {
        return refused(
            "the witnesses have signed nothing yet: they do within a minute or two of the server's start",
        );
    }
    let target = std::path::absolute(target)?;
    if target.starts_with(&layout.root) {
        return refused("the copy belongs outside the server's directory, on another disk");
    }
    let existed = target.try_exists()?;
    if existed && std::fs::read_dir(&target)?.next().is_some() && !holds_heads(&target)? {
        return refused("that directory holds something else: name a new one");
    }
    rtk_ipc::ensure_secure_socket_dir(&target)?;
    // A log may be ahead of the heads that vouch for it and never behind them. So the heads are read
    // first and put down last, and the audit log's between the two, as the broker writes them.
    let anchors =
        [heads.clone(), heads.with_extension("audit.rce")].map(|file| (std::fs::read(&file), file));
    let changes = heads.with_file_name(rtk_broker::mirror::CHANGES);
    if changes.try_exists()? {
        replace(&target, name(&changes)?, &std::fs::read(&changes)?)?;
    }
    for log in [
        heads.with_extension("log.db"),
        heads.with_extension("audit.db"),
    ] {
        let name = name(&log)?;
        let fresh = target.join(format!("{name}.new"));
        let _ = std::fs::remove_file(&fresh);
        super::copies::copy_database(&log, &fresh)?;
        std::fs::rename(&fresh, target.join(name))?;
    }
    for (contents, file) in anchors.into_iter().rev() {
        replace(&target, name(&file)?, &contents?)?;
    }
    Ok(())
}

fn name(path: &Path) -> Result<&str> {
    path.file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::malformed("file name"))
}

fn holds_heads(directory: &Path) -> Result<bool> {
    for entry in std::fs::read_dir(directory)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("heads") && name.ends_with(".rce") {
            return Ok(true);
        }
    }
    Ok(false)
}
