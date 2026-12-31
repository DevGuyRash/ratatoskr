//! A custodian with keys of its own, in place of one that must not go on (PRD §7.7).
//!
//! A repeated use ordinal shows that a custodian's state was put back or copied. Its signing key
//! stays the same through every rotation, so the only way on is another custodian. The old one
//! and the secrets in it end together: whoever set it up is told which secrets those are, because
//! their creators rotate each at its source.
//!
//! The administrator, or the user of a user installation, asks for it here. A marker beside the
//! store says so, and the custodian makes room at its next start, before it opens anything. The
//! marker goes last, so a start that was cut off begins again and never opens half a store. The
//! daemon certifies the new keys, and its next entry in the log carries them in place of the old
//! ones: from then on nobody seals a secret to those.
use super::{RESTORE_FILE, Replaced, Restores, remove_if_present};
use crate::{Error, Result, domain};
use rtk_crypto::log::{self, Step};
use rtk_custodian::{Custodian, StoreConfig, backup::HeldSecret};
use rtk_types::Outcome;
use std::path::Path;

const MARKER: &str = "successor.wanted";
const KEYS: &str = "keys.rce";

fn ask(directory: &Path) -> Result<()> {
    std::fs::File::create(directory.join(MARKER))?.sync_all()?;
    Ok(rtk_crypto::private_fs::sync_directory(directory)?)
}

/// Make room for a new custodian if somebody asked for one.
pub(super) async fn begin(store: &StoreConfig, directory: &Path) -> Result<()> {
    let marker = directory.join(MARKER);
    if !marker.try_exists()? {
        return Ok(());
    }
    // A backup that waits here is sealed under the old keys.
    for name in [RESTORE_FILE, KEYS, "machine.key"] {
        remove_if_present(&directory.join(name))?;
    }
    rtk_crypto::private_fs::sync_directory(directory)?;
    let old = Replaced::of(store, directory);
    old.set_aside().await?;
    old.discard_aside().await?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    remove_if_present(&marker)?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    log::note!(
        Info,
        Step::Custodian,
        "the earlier custodian and its secrets are gone, one with new keys starts"
    );
    Ok(())
}

impl Restores {
    /// End `custodian` for a new one and restart. The request is on the disk before the stop, so
    /// a failure to keep it changes nothing.
    pub(super) async fn succeed(&self, custodian: &Custodian) -> Result<Vec<HeldSecret>> {
        ask(&self.directory)?;
        let held = custodian.stop_for_successor().await;
        self.restart_soon();
        Ok(held)
    }
}

/// Show what the custodian of the user installation in `state` holds and, with `discard`, have
/// another one with new keys take its place at the next start. The daemon is stopped.
pub async fn succeed(state: &Path, discard: bool) -> Result<()> {
    let directory = state.join("custodian");
    if !directory.join(KEYS).try_exists()? {
        return Err(Error::refused(
            Outcome::NotFound,
            "this directory has no custodian of its own",
        ));
    }
    let provision = super::network_provision(state)?;
    let store = super::store_of(provision.as_ref(), &directory)?;
    let held = async {
        let keys = super::key_store(&directory)?;
        rtk_custodian::backup::held_in(store, keys.as_ref(), &mut rand_core::OsRng)
            .await
            .map_err(domain)
    }
    .await;
    let held = match held {
        Ok(held) => Some(held),
        // A store that no longer opens is a reason for a new custodian, not against one.
        Err(_) if discard => None,
        Err(error) => return Err(error),
    };
    if discard {
        ask(&directory)?;
    }
    show(held.as_deref(), discard, "start the daemon again")
}

/// The same for the installed custodian of `service`, which goes on running and restarts itself.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub async fn succeed_installed(service: crate::service::Service, discard: bool) -> Result<()> {
    let held = super::administration::succeed_installed(service, discard).await?;
    show(Some(&held), discard, "the service restarts by itself")
}

fn show(held: Option<&[HeldSecret]>, discard: bool, start: &str) -> Result<()> {
    let next = if discard {
        format!(
            "{start}. Each creator named here rotates the secret at the service that issued it: only that ends what a copy still holds. Then put the new values in again"
        )
    } else {
        "nothing was changed. Run this again with --discard-secrets for a custodian with new keys. All secrets named here are lost with the old one".to_owned()
    };
    crate::recovery::print(&serde_json::json!({
        "secrets": held,
        "new_custodian": discard,
        "next": next,
    }))
}
