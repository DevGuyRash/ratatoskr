//! WASM extensions in the daemon (PRD §16; spec 12 §16).
//!
//! Operators provision signed modules and the keys that vouch for them in private files under
//! the daemon's state directory. Nothing a sender, a guest or an API caller supplies can install
//! code, name a signer, or widen a budget.
#![cfg(unix)]

mod broker;
mod catalog;
mod child;
mod effect;
mod service;
pub use broker::{BrokerProvision, load_broker_policy};
pub(crate) use catalog::{Catalog, grant_name};
pub use catalog::{EndpointProvision, NetworkProvision, PinnedPackage};
pub use child::ext_host;
pub use service::{Extensions, Installation, Invocation, SwapPlan, Swapped};

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{io::Read, os::unix::fs::MetadataExt, path::Path};
use zeroize::Zeroizing;

/// A provision holds one package of at most 512 KiB plus its manifest.
const MAX_PROVISION: usize = 1024 * 1024;

/// Read an operator-owned provision file. Absence is `None`; a file that is not a regular file
/// owned by this user and closed to writes by anyone else, is oversized, or does not decode is
/// refused, because it names the keys that code is trusted under.
pub(crate) fn read_provision<T: Serialize + for<'de> Deserialize<'de>>(
    path: &Path,
) -> Result<Option<T>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file()
        || metadata.len() > MAX_PROVISION as u64
        || metadata.mode() & 0o022 != 0
        || metadata.uid() != nix::unistd::geteuid().as_raw()
    {
        return Err(Error::malformed("extension provision file"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    std::fs::File::open(path)?
        .take(MAX_PROVISION as u64 + 1)
        .read_to_end(&mut bytes)?;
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
