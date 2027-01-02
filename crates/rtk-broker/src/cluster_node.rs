//! The nodes of a cluster that took conversations over (PRD §18.4).
//!
//! The members appoint one server by its key, so every node of its cluster holds that key and only
//! the one that leads serves ([`crate::Leases`]). The first node is the directory that the
//! appointment was installed in. Each further one is made from it here. The nodes share the stores,
//! the journals and the volume with the attachments. The audit log is each node's own, as in every
//! cluster, and goes on from the copy it starts with.

use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};

use rtk_env::log::{Step, note};

use crate::config::{BrokerConfig, LeaseConfig};
use crate::error::{BrokerError, BrokerResult};
use crate::place::{self, Standing};

/// What a node says that no longer leads. Its service manager starts it again, and it stands by.
pub const STOOD_DOWN: &str =
    "this node no longer leads its cluster, so it stopped. Started again it stands by";

fn unusable(path: &Path, error: impl std::fmt::Display) -> BrokerError {
    BrokerError::Config(format!("{}: {error}", path.display()))
}

/// Make the state directory of `config` a further node of the cluster whose first node keeps its
/// state in `first`. `audit` is that node's audit log where it lies beside retained heads instead.
/// It can run again after an interruption, and changes nothing once the node has its key.
pub async fn add_node(
    config: &BrokerConfig,
    first: &Path,
    audit: Option<&Path>,
) -> BrokerResult<()> {
    let dir = &config.state.dir;
    let signing = config.signing_directory();
    if config.state.successor.is_none() || config.lease == LeaseConfig::Single {
        return Err(BrokerError::Config(
            "a further node needs state.successor and the [lease] of the cluster it joins".into(),
        ));
    }
    std::fs::create_dir_all(dir).map_err(|e| unusable(dir, e))?;
    let _held = crate::launch::hold(dir).await?;
    let source = first.join(signing.file_name().unwrap_or_default());
    let key = |at: &Path| crate::BrokerKeys::load(at, crate::KT_KEY_NAME);
    let appointed = key(&source).map_err(|_| {
        BrokerError::Config(format!(
            "{} holds no broker.seed of an appointed server. Name the state directory of the \
             node that the appointment was installed in",
            source.display()
        ))
    })?;
    if crate::keys::has_seed(&signing) {
        if key(&signing)?.verifying_key() == appointed.verifying_key() {
            return Ok(());
        }
        return Err(BrokerError::Config(
            "this node holds another key. If the first node changed its keys, give this one the \
             new broker.seed with `rtkd server rotate-node-keys`"
                .into(),
        ));
    }
    let claim_error = |e| unusable(dir, e);
    match place::standing(dir).map_err(claim_error)? {
        Standing::Here => {}
        Standing::Unclaimed if !crate::launch::holds_database(dir)? => {
            let path = dir.canonicalize().map_err(claim_error)?;
            place::claim(dir, &path).map_err(claim_error)?;
        }
        _ => {
            return Err(BrokerError::Config(format!(
                "{} holds another server. Give the new node an empty directory",
                dir.display()
            )));
        }
    }
    // Everything public that these servers left about their keys and the spaces that moved.
    for server in servers(first)? {
        let name = server.strip_prefix(first).unwrap_or(Path::new(""));
        share(&server, &dir.join(name), None)?;
    }
    let partners = Path::new(crate::mirror::DIRECTORY);
    if first.join(partners).is_dir() {
        share(&first.join(partners), &dir.join(partners), None)?;
    }
    copy_private(&first.join("member-feed.key"), &dir.join("member-feed.key"))?;
    let log = audit.map_or_else(|| first.join("audit.db"), Path::to_path_buf);
    if !log.is_file() {
        return Err(BrokerError::Failed("missing original signed audit log"));
    }
    crate::witnessing::copy_audit(&log, &dir.join("audit.db"))?;
    // Last, so that whatever was interrupted before is made again.
    std::fs::create_dir_all(&signing).map_err(|e| unusable(&signing, e))?;
    copy_private(&source.join("broker.seed"), &signing.join("broker.seed"))?;
    note!(
        Info,
        Step::Broker,
        "made a further node of an appointed cluster, mount the volume with the attachments at blobs before it starts"
    );
    Ok(())
}

/// The state directory itself, and the one of every replacement below it.
fn servers(state: &Path) -> BrokerResult<Vec<PathBuf>> {
    let mut found = vec![state.to_owned()];
    for entry in std::fs::read_dir(state).map_err(|e| unusable(state, e))? {
        let path = entry.map_err(|e| unusable(state, e))?.path();
        let replacement = path
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(|name| name.strip_prefix("sequencer-"))
            .is_some_and(|n| n.parse::<u64>().is_ok());
        if replacement {
            found.push(path);
        }
    }
    Ok(found)
}

/// Copy the public records beside one server's keys. `without` is one that each node keeps itself.
pub(crate) fn share(from: &Path, to: &Path, without: Option<&str>) -> BrokerResult<()> {
    for entry in std::fs::read_dir(from).map_err(|e| unusable(from, e))? {
        let path = entry.map_err(|e| unusable(from, e))?.path();
        let Some(name) = path.file_name().filter(|name| {
            path.extension() == Some(OsStr::new("rce"))
                && path.is_file()
                && *name != OsStr::new(crate::mirror::PENDING)
                && without.is_none_or(|own| *name != OsStr::new(own))
        }) else {
            continue;
        };
        let bytes = std::fs::read(&path).map_err(|e| unusable(&path, e))?;
        crate::witnessing::persist(&to.join(name), &bytes)?;
    }
    Ok(())
}

fn copy_private(from: &Path, to: &Path) -> BrokerResult<()> {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    rtk_crypto::private_fs::open(from)
        .and_then(|mut file| std::io::Read::read_to_end(&mut file, &mut bytes))
        .map_err(|e| unusable(from, e))?;
    let parent = to
        .parent()
        .ok_or_else(|| BrokerError::refused(rtk_types::Outcome::Malformed))?;
    let mut file = tempfile::Builder::new()
        .make_in(parent, |path| rtk_crypto::private_fs::create(path))
        .map_err(|e| unusable(to, e))?;
    file.write_all(&bytes)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|e| unusable(to, e))?;
    file.persist(to).map_err(|e| unusable(to, e.error))?;
    rtk_crypto::private_fs::sync_directory(parent).map_err(|e| unusable(to, e))
}

/// A node that lacks the shared volume would find every attachment missing and withhold them all
/// from the members (§19).
pub(crate) fn require_files(state: &Path) -> BrokerResult<()> {
    let blobs = state.join("blobs");
    if blobs.is_dir() {
        return Ok(());
    }
    Err(BrokerError::Config(format!(
        "the nodes of a cluster share the attachments, and {} is not there. Mount the volume of \
         the first node, or make an empty directory if the server never had attachments",
        blobs.display()
    )))
}
