//! WASM extensions in the daemon (PRD §16; spec 12 §16).
//!
//! Operators provision signed modules and the keys that vouch for them in private files under
//! the daemon's state directory. Nothing a sender, a guest or an API caller supplies can install
//! code, name a signer, or widen a budget.
#![cfg(any(unix, windows))]

mod broker;
mod catalog;
mod child;
mod defects;
mod effect;
mod service;
pub(crate) use broker::{BROKER_RUNTIME, FILE as METADATA_FILE};
pub use broker::{
    BrokerProvision, LivePolicy, load_broker_policy, provision_broker_policy, stage_broker_swap,
};
pub(crate) use catalog::{Catalog, grant_name};
pub use catalog::{EndpointProvision, NetworkProvision, PinnedPackage, provision};
pub(crate) use catalog::{FILE, check};
pub use child::ext_host;
pub use defects::{ERROR_WATCHER, ERROR_WATCHER_MODULE, error_watcher};
pub(crate) use effect::Looked;
#[cfg(feature = "notify")]
pub(crate) use effect::declaration;
pub use service::{Extensions, Installation, Invocation, SwapPlan, Swapped};

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fs::File, io::Read, path::Path};
use zeroize::Zeroizing;

/// A provision holds one package of at most 512 KiB plus its manifest.
const MAX_PROVISION: usize = 1024 * 1024;

/// Open a provision file that only this user can change; anything else is `PermissionDenied`.
#[cfg(unix)]
fn open_provision(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.mode() & 0o022 != 0
        || metadata.uid() != nix::unistd::geteuid().as_raw()
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    File::open(path)
}
/// Open a provision file that only this user can change; anything else is `PermissionDenied`.
#[cfg(windows)]
fn open_provision(path: &Path) -> std::io::Result<File> {
    rtk_crypto::private_fs::open(path)
}

/// Read an operator-owned provision file. Absence is `None`; a file that is not a regular file
/// owned by this user and closed to writes by anyone else, is oversized, or does not decode is
/// refused, because it names the keys that code is trusted under.
pub(crate) fn read_provision<T: Serialize + for<'de> Deserialize<'de>>(
    path: &Path,
) -> Result<Option<T>> {
    let file = match open_provision(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(Error::malformed("extension provision file"));
        }
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_PROVISION as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PROVISION {
        return Err(Error::malformed("extension provision file"));
    }
    rtk_codec::from_slice_with_limits(
        &bytes,
        rtk_codec::Limits {
            max_size: MAX_PROVISION,
            max_depth: 32,
            max_seq_len: 65536,
        },
    )
    .map(Some)
    .map_err(|_| Error::malformed("extension provision"))
}
