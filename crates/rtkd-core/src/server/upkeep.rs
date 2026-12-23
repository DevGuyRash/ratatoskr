//! Keeping a server: what it is and whether members reach it, its certificate, its witnesses, and
//! copies of it (PRD §7.6, §19).
use super::{Layout, issue};
use crate::{Error, Result, ops::domain};
use rtk_kt::WitnessRecord;
use rtk_sdk::provision::{Connection, WitnessRoute};
use rtk_types::{Outcome, Timestamp};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
};

/// In a final backup: nobody restored it yet.
const FINAL: &str = "final";
/// Marks a server that moved away, whose directory must not run again.
const MOVED: &str = "moved";
/// Where the heads the witnesses signed are kept. They have to outlive the state they vouch for, so
/// an ordinary backup leaves them out and says so.
const WITNESSED: &str = "witnessed";

/// Held by whatever runs or copies the server, so that neither happens twice at once.
pub struct Lock(#[allow(dead_code)] std::fs::File);

impl Layout {
    /// Take the server for this process, or say that something else has it.
    pub fn lock(&self) -> Result<Lock> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("lock"))?;
        file.try_lock().map_err(|_| {
            Error::refused(
                Outcome::PolicyDenied,
                "this server is running: stop it first",
            )
        })?;
        Ok(Lock(file))
    }

    /// Refuse to run a server that was moved elsewhere: two of them would issue two histories.
    pub fn require_here(&self) -> Result<()> {
        self.require()?;
        if self.root.join(MOVED).try_exists()? {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "this server was moved by a final backup; run it where that was restored",
            ));
        }
        Ok(())
    }

    pub fn read_connection(&self) -> Result<Connection> {
        self.require()?;
        crate::connection::read(&self.connection())
    }
}

/// One thing an operator should know about their server.
pub struct Finding {
    pub state: State,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Good,
    /// A choice that is the operator's, and that members can see.
    Notable,
    /// Members cannot use the server, or soon cannot.
    Broken,
}
impl State {
    fn broken_unless(good: bool) -> Self {
        if good { Self::Good } else { Self::Broken }
    }
    fn notable_unless(good: bool) -> Self {
        if good { Self::Good } else { Self::Notable }
    }
}

fn day(at: Timestamp) -> String {
    i64::try_from(at.as_millis() / 1000)
        .ok()
        .and_then(|seconds| time::OffsetDateTime::from_unix_timestamp(seconds).ok())
        .map(|at| at.date().to_string())
        .unwrap_or_default()
}

/// What is right and wrong with the server, ending with whether its broker answers as members
/// reach it.
pub async fn check(layout: &Layout) -> Result<(Connection, Vec<Finding>)> {
    use rtk_env::Clock;
    let connection = layout.read_connection()?;
    let config = rtk_broker::BrokerConfig::load(&layout.broker_configuration()).map_err(domain)?;
    let mut findings = Vec::new();
    let mut found = |state: State, text: String| findings.push(Finding { state, text });
    let broker = layout.broker();
    let keys = rtk_sdk::local_broker::key(&broker).map_err(domain)?;
    let log = rtk_sdk::local_broker::kt_trust(&broker).map_err(domain)?;
    let same = connection.broker.broker == keys
        && connection.kt.log_key == log.log_key
        && connection.kt.vrf == log.vrf;
    found(
        State::broken_unless(same),
        if same {
            "The connection file names this broker's keys.".into()
        } else {
            "The connection file names other keys than this broker has: nobody can join with it."
                .into()
        },
    );
    let now = rtk_env::SystemClock.now();
    let chain = config.state_path(&config.server.tls_cert);
    if config.acme.is_some() && !chain.try_exists()? {
        found(State::Good, "The certificate comes over ACME.".into());
    } else {
        let text = std::fs::read_to_string(&chain)?;
        let leaf = text
            .split_inclusive("-----END CERTIFICATE-----")
            .next()
            .unwrap_or_default();
        let der = rtk_sdk::provision::certificate_from_pem(leaf).map_err(domain)?;
        let until = rtk_net::tls::certificate_expiry(&der).map_err(domain)?;
        let left = until.saturating_since(now);
        found(
            State::broken_unless(left > rtk_types::DurationMs::from_days(30)),
            format!(
                "The certificate is valid until {}{}",
                day(until),
                if left > rtk_types::DurationMs::from_days(30) {
                    "."
                } else {
                    ": renew it. `rtkd server certificate` does that for a server with an authority of its own."
                }
            ),
        );
    }
    let witnesses = &connection.kt.witnesses;
    found(
        State::notable_unless(!witnesses.is_member_operated()),
        if witnesses.is_member_operated() {
            "No independent witness watches the transparency log: spaces here are sealed, never host-confidential.".into()
        } else {
            format!(
                "{} of {} independent witnesses have to co-sign the transparency log.",
                witnesses.k,
                witnesses.witnesses.len()
            )
        },
    );
    let undeclared = std::fs::read_to_string(layout.broker_configuration())?
        .matches(super::UNDECLARED)
        .count();
    if undeclared > 0 {
        found(
            State::Notable,
            format!(
                "{undeclared} answers about retention, encryption and legal demands in {} say \"{}\". Members read them.",
                layout.broker_configuration().display(),
                super::UNDECLARED
            ),
        );
    }
    let answer = reach(&connection).await;
    found(
        State::broken_unless(answer.is_ok()),
        match answer {
            Ok(()) => format!(
                "The broker answers at {} with its own log, as members see it.",
                connection.broker.endpoint
            ),
            Err(_) => format!(
                "The broker does not answer at {}. If it runs, look at its certificate, the listening address and the way there.",
                connection.broker.endpoint
            ),
        },
    );
    Ok((connection, findings))
}

/// Read the log's head the way a member's machine does: its address, its certificate, its key.
async fn reach(connection: &Connection) -> Result<()> {
    let destination =
        rtk_net::Destination::parse(&format!("{}/v1/kt/checkpoint", connection.broker.origin()))
            .map_err(domain)?;
    let network = crate::endpoint::pinned_network(
        &destination,
        connection.broker.ca.clone(),
        connection.broker.addresses.clone(),
        None,
    )?;
    let response = network
        .send(
            rtk_net::HttpRequest::new(
                http::Method::GET,
                destination,
                zeroize::Zeroizing::new(Vec::new()),
            ),
            rtk_net::Limits {
                absolute: rtk_types::DurationMs::from_secs(15),
                response_bytes: 64 * 1024,
                ..Default::default()
            },
            rtk_net::SendProgress::default(),
        )
        .await
        .map_err(domain)?;
    if response.status != http::StatusCode::OK {
        return Err(Error::refused(Outcome::TargetUnavailable, "broker log"));
    }
    rtk_kt::CheckpointNote::from_note(response.body.to_vec())
        .and_then(|note| note.verify_log_signature(&connection.kt.log_key))
        .map_err(domain)
}

/// Replace the certificate of a server with an authority of its own. Members keep trusting that
/// authority, so nothing has to be handed out again.
pub fn renew_certificate(layout: &Layout) -> Result<()> {
    let connection = layout.read_connection()?;
    if !layout.broker().join("ca-key.pem").try_exists()? {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this server's certificate is not from an authority of its own: renew it where it comes from",
        ));
    }
    let destination = rtk_net::Destination::parse(&connection.broker.endpoint).map_err(domain)?;
    issue(&layout.broker(), destination.host())?;
    Ok(())
}

/// After the operator's daemon took on another root (`rtkd org-root`, PRD §18.6): have the broker
/// pin it and the connection file name it. The old file would have everyone who joins with it trust
/// the root that was given up. Returns the new connection when there was anything to change.
pub fn follow_root(layout: &Layout) -> Result<Option<Connection>> {
    let mut connection = layout.read_connection()?;
    let Some(held) = crate::connection::pinned(&layout.operator())? else {
        return Ok(None);
    };
    // The daemon takes a replacement on when it starts, which is after the broker did.
    let anchor = crate::founded_root::replaced_anchor(&layout.operator())?
        .filter(|new| new.generation >= held.broker.anchor.generation)
        .unwrap_or(held.broker.anchor);
    let pinned: rtk_broker::TrustAnchor =
        rtk_codec::from_slice(&std::fs::read(layout.broker().join(super::TRUST))?)
            .map_err(domain)?;
    let same = |other: &rtk_broker::TrustAnchor| {
        other.root == anchor.root && other.generation == anchor.generation
    };
    if same(&connection.broker.anchor) && same(&pinned) {
        return Ok(None);
    }
    if anchor.org != connection.broker.anchor.org {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the operator's daemon belongs to another organization than this server",
        ));
    }
    connection.broker.anchor = anchor;
    let text = connection.to_toml().map_err(domain)?;
    crate::connection::replace(
        &layout.broker(),
        super::TRUST,
        &rtk_codec::to_vec(&connection.broker.anchor).map_err(domain)?,
    )?;
    crate::connection::write(&layout.operator(), &connection)?;
    crate::connection::replace(&layout.root, super::CONNECTION, text.as_bytes())?;
    Ok(Some(connection))
}

/// An independent party's witness, as its operator describes it.
pub struct Witness {
    pub record: WitnessRecord,
    pub route: WitnessRoute,
}

/// Have `witnesses` co-sign this server's log and journals, `required` of them at least. Takes
/// effect for the broker at its next start, and for members once they connect with the new
/// connection file, whose fingerprint is another one.
pub fn set_witnesses(layout: &Layout, witnesses: Vec<Witness>, required: u8) -> Result<Connection> {
    let mut connection = layout.read_connection()?;
    let configuration = layout.broker_configuration();
    let config = rtk_broker::BrokerConfig::load(&configuration).map_err(domain)?;
    let records: Vec<_> = witnesses.iter().map(|w| w.record.clone()).collect();
    let mut policy =
        rtk_kt::WitnessPolicy::new(required, records, config.operator.independence.clone())
            .map_err(|_| {
                Error::refused(
                    Outcome::PolicyDenied,
                    "at least two witnesses have to be required, and that many given (PRD §7.6)",
                )
            })?;
    // The same party runs the identity authority, which is no independent witness either.
    policy.identity_authority_operator = Some(config.operator.independence.clone());
    policy.validate_pins().map_err(|_| {
        Error::refused(
            Outcome::PolicyDenied,
            "these witnesses are not independent of you or of each other, or a declaration does not verify",
        )
    })?;
    connection.kt.witnesses = policy.clone();
    connection.witness_routes.clear();
    let mut network = rtk_broker::witnessing::WitnessNetwork {
        ca: Vec::new(),
        internal_destinations: Vec::new(),
    };
    for witness in witnesses {
        let origin = rtk_sdk::provision::witness_origin(&witness.record).map_err(domain)?;
        if !witness.route.ca.is_empty() && !network.ca.contains(&witness.route.ca) {
            network.ca.push(witness.route.ca.clone());
        }
        if !witness.route.addresses.is_empty() {
            network
                .internal_destinations
                .push((origin.clone(), witness.route.addresses.clone()));
        }
        if witness.route != WitnessRoute::default() {
            connection.witness_routes.insert(origin, witness.route);
        }
    }
    let connection_text = connection.to_toml().map_err(domain)?;
    // What the witnesses signed stays apart from the state it vouches for (§19).
    let heads = layout.root.join(WITNESSED);
    rtk_ipc::ensure_secure_socket_dir(&heads)?;
    let witnessing = rtk_broker::witnessing::JournalWitnessing {
        policy,
        origin: format!(
            "rtk.{}/journals/1",
            connection.domain().unwrap_or("organization")
        ),
        retained_heads: heads.join("heads.rce"),
        network,
    };
    let text = std::fs::read_to_string(&configuration)?;
    let text = if config.journal.witnessing.is_some() {
        text
    } else {
        let line = "[journal.authority]";
        if text.matches(line).count() != 1 || text.lines().any(|line| line.trim() == "[journal]") {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "broker.toml was rearranged: add `witnessing = \"witnessing.rce\"` under [journal] yourself and repeat this",
            ));
        }
        text.replace(
            line,
            &format!("[journal]\nwitnessing = \"witnessing.rce\"\n\n{line}"),
        )
    };
    let config = rtk_broker::BrokerConfig::parse(&text).map_err(domain)?;
    let file = config.state_path(
        config
            .journal
            .witnessing
            .as_deref()
            .unwrap_or(Path::new("")),
    );
    if file != layout.broker().join("witnessing.rce") {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "broker.toml names a witnessing file of your own: change that one",
        ));
    }
    crate::connection::replace(
        &layout.broker(),
        "witnessing.rce",
        &rtk_codec::to_vec(&witnessing).map_err(domain)?,
    )?;
    crate::connection::replace(&layout.broker(), "broker.toml", text.as_bytes())?;
    crate::connection::write(&layout.operator(), &connection)?;
    crate::connection::replace(&layout.root, super::CONNECTION, connection_text.as_bytes())?;
    Ok(connection)
}

/// Copy the server to the new directory `target`. `last` moves it instead: it has to be stopped,
/// and never runs here again.
///
/// The primary database is copied before the journals. A journal is the commit point (§19), so a
/// copy whose journals are the newer part is one the broker completes at its next start.
pub fn back_up(layout: &Layout, target: &Path, last: bool) -> Result<()> {
    layout.require_here()?;
    require_whole(layout)?;
    let _lock = last.then(|| layout.lock()).transpose()?;
    if target.try_exists()? {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the backup needs a new directory",
        ));
    }
    let partial = target.with_extension("partial");
    if partial.try_exists()? {
        std::fs::remove_dir_all(&partial)?;
    }
    copy(
        &layout.root,
        &partial,
        if last { None } else { Some(WITNESSED) },
    )?;
    if last {
        std::fs::write(partial.join(FINAL), b"")?;
        std::fs::write(layout.root.join(MOVED), b"")?;
        rtk_crypto::private_fs::sync_directory(&layout.root)?;
    }
    std::fs::rename(&partial, target)?;
    Ok(())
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

fn copy(from: &Path, to: &Path, without: Option<&str>) -> Result<()> {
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
        if without.is_some_and(|name| name == text) {
            continue;
        }
        if kind.is_dir() {
            copy(&source, &target, None)?;
        } else if !kind.is_file()
            || ["-wal", "-shm", "-journal", ".init-lock"]
                .iter()
                .any(|end| text.ends_with(end))
            || matches!(&*text, "lock" | "local-api.token")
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

/// Put a backup into the new directory `layout` describes. A final one is used up by that.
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
    if partial.try_exists()? {
        std::fs::remove_dir_all(&partial)?;
    }
    copy(&source.root, &partial, None)?;
    if let Some(witnessed) = witnessed {
        copy(witnessed, &partial.join(WITNESSED), None)?;
    }
    let last = partial.join(FINAL).try_exists()?;
    if last {
        std::fs::remove_file(partial.join(FINAL))?;
    }
    // Until the backup is known to be used up, the new directory is a copy like any other.
    let marker = partial.join("broker").join(rtk_broker::RESTORE_MARKER);
    std::fs::write(&marker, b"")?;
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
    if last {
        // Before the backup is used up: what fails here leaves it whole.
        let machine = rtk_crypto::MachineId::detect().map_err(domain)?;
        bind_keys(&partial.join("operator"), &machine)?;
    }
    let restored = match last {
        false => Restored::Copy,
        true => match std::fs::remove_file(source.root.join(FINAL))
            .and_then(|()| rtk_crypto::private_fs::sync_directory(&source.root))
        {
            Ok(()) => {
                std::fs::remove_file(&marker)?;
                Restored::Whole
            }
            Err(_) => Restored::Unmarked,
        },
    };
    std::fs::rename(&partial, &layout.root)?;
    Ok(restored)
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

/// Read a witness's record as `rtkd witness-configure` prints it.
pub fn read_witness(path: &Path, addresses: Vec<IpAddr>, ca: Option<&PathBuf>) -> Result<Witness> {
    let text = std::fs::read_to_string(path)?;
    let record: WitnessRecord = serde_json::from_str(&text).map_err(|_| {
        Error::malformed("witness record: use the file its operator sent, unchanged")
    })?;
    record.verify_declaration().map_err(domain)?;
    let ca = match ca {
        Some(path) => rtk_sdk::provision::certificate_from_pem(&std::fs::read_to_string(path)?)
            .map_err(domain)?,
        None => Vec::new(),
    };
    Ok(Witness {
        record,
        route: WitnessRoute { addresses, ca },
    })
}
