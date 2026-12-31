//! Joining a machine to somebody else's broker with an operator's connection file (PRD §4.1, §7.6,
//! §18.1): what it pins, and where the daemon and the native client read it.
use crate::{Error, Result, endpoint::RemoteBrokerProvision};
use rtk_sdk::provision::Connection;
use rtk_types::{HasOutcome, Outcome};
use std::path::Path;

/// The accepted connection file, as the person compared it.
const FILE: &str = "connection.toml";
const BROKER: &str = "remote-broker.rce";
const LOG: &str = "kt-trust.rce";

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "connection file")
}

fn optional(path: &Path) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(rtk_sdk::provision::MAX_CONNECTION as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > rtk_sdk::provision::MAX_CONNECTION {
        return Err(Error::malformed("connection file size"));
    }
    Ok(Some(bytes))
}

/// Read and check a connection file somebody handed over. Nothing is trusted yet.
pub fn read(path: &Path) -> Result<Connection> {
    let bytes =
        optional(path)?.ok_or_else(|| Error::refused(Outcome::NotFound, "connection file"))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| Error::malformed("connection file"))?;
    Connection::from_toml(text).map_err(domain)
}

/// What this state directory pins for its remote broker. The two files the daemon and the native
/// client read decide; the connection file they came from adds how to reach private witnesses.
pub(crate) fn pinned(state: &Path) -> Result<Option<Connection>> {
    let Some(broker) = optional(&state.join(BROKER))? else {
        return Ok(None);
    };
    let log = state.join(LOG);
    if !log.try_exists()? {
        return Ok(None);
    }
    let broker: RemoteBrokerProvision =
        rtk_codec::from_slice(&broker).map_err(|_| Error::malformed("remote broker"))?;
    let witness_routes = match optional(&state.join(FILE))? {
        Some(_) => read(&state.join(FILE))?.witness_routes,
        None => Default::default(),
    };
    Ok(Some(Connection {
        broker,
        kt: crate::read_trust_bundle(&log)
            .map_err(|outcome| Error::refused(outcome, "log trust"))?,
        witness_routes,
    }))
}

/// Pin `connection` in the state directory of a machine that joins, once the person said that its
/// fingerprint is the operator's.
///
/// A directory that already holds an identity of another organization keeps it: one endpoint has
/// one organization. A newer file of the same organization and log replaces the earlier one.
pub fn install(state: &Path, connection: &Connection) -> Result<()> {
    match pinned(state)? {
        Some(held) => {
            let (old, new) = (&held.broker.anchor, &connection.broker.anchor);
            if old.org != new.org
                || old.root != new.root
                || held.kt.log_key != connection.kt.log_key
                || held.kt.vrf != connection.kt.vrf
            {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "this state directory belongs to another organization or log; give the new one a directory of its own",
                ));
            }
        }
        None if state.join("endpoint.db").try_exists()? => {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "this state directory already has an identity of its own; connect a new one with --state-dir",
            ));
        }
        None => {}
    }
    write(state, connection)
}

/// Write the pins. Each file is replaced whole, and repeating an interrupted call completes it.
pub(crate) fn write(state: &Path, connection: &Connection) -> Result<()> {
    let text = connection.to_toml().map_err(domain)?;
    #[cfg(any(unix, windows))]
    rtk_ipc::ensure_secure_socket_dir(state)?;
    let config = state.join("daemon.toml");
    let daemon = match optional(&config)? {
        Some(bytes) => crate::config::DaemonConfig::from_toml(
            std::str::from_utf8(&bytes).map_err(|_| Error::malformed("configuration UTF-8"))?,
        )?,
        None => Default::default(),
    };
    let daemon = daemon.with_broker_endpoint(&connection.broker.endpoint)?;
    replace(
        state,
        LOG,
        &rtk_codec::to_vec(&connection.kt).map_err(domain)?,
    )?;
    replace(
        state,
        BROKER,
        &rtk_codec::to_vec(&connection.broker).map_err(domain)?,
    )?;
    replace(state, FILE, text.as_bytes())?;
    replace(state, "daemon.toml", daemon.to_toml()?.as_bytes())
}

/// Replace one file of `directory` whole, durably.
pub(crate) fn replace(directory: &Path, name: &str, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut pending = tempfile::NamedTempFile::new_in(directory)?;
    pending.write_all(contents)?;
    pending.as_file().sync_all()?;
    pending
        .persist(directory.join(name))
        .map_err(|error| error.error)?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}

/// The recipient trust anchors installed locally at either kind of separated custodian (§7.6).
#[cfg(any(
    feature = "remote-custodian",
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) fn recipient_pins(
    broker: &RemoteBrokerProvision,
    log: rtk_sdk::KtTrust,
) -> Result<rtk_custodian::KeyPins> {
    rtk_broker::ServerKeyRotation::predecessors(
        broker.broker,
        Some((&log.log_key, log.vrf)),
        broker.server_rotations.iter(),
    )
    .map_err(domain)?;
    Ok(rtk_custodian::KeyPins {
        root: broker
            .anchor
            .org_root()
            .map_err(|_| Error::malformed("pinned org root"))?,
        origin: log.origin,
        log_key: log.log_key,
        vrf: log.vrf,
        witnesses: log.witnesses,
    })
}
