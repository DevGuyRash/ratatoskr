//! Native release-channel refresh and verified installation (PRD §7.8; spec 05 §7.8).
use crate::{Error, Result};
use rtk_env::Clock;
use rtk_types::{HasOutcome, Outcome};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, path::Path, sync::Arc};

/// Installer-delivered public trust, independent of the broker and its update surface.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseConfiguration {
    pub trust: rtk_kt::ReleaseTrust,
    /// Public release descriptor delivered by the signed installer, before update state exists.
    pub installer_artifact: Option<rtk_kt::ReleaseArtifact>,
    pub endpoint: String,
    pub ca: Vec<Vec<u8>>,
    pub addresses: Vec<IpAddr>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleasePackage {
    pub update: rtk_kt::ReleaseUpdate,
    pub rotations: Vec<(rtk_kt::ReleaseSignerSet, Vec<rtk_kt::ReleaseSignature>)>,
    pub artifact: Vec<u8>,
}

/// Check that `destination` still holds the release its channel accepted (PRD §25 B2): the
/// program was verified before it was written, and nothing replaced it since.
pub async fn installed(state: &Path, destination: &Path) -> Result<rtk_kt::ReleaseArtifact> {
    let database = state.join("release.db");
    let destination = destination.to_owned();
    crate::custody::pool()?
        .submit(move || {
            if !database.is_file() || !destination.is_file() {
                return Err(Error::refused(
                    Outcome::TargetUnavailable,
                    "no verified release is installed",
                ));
            }
            let accepted = rtk_kt::ReleaseChannel::accepted_at(&database)
                .map_err(domain)?
                .ok_or_else(|| {
                    Error::refused(
                        Outcome::TargetUnavailable,
                        "no verified release is installed",
                    )
                })?;
            if rtk_crypto::sha256(&std::fs::read(&destination)?) != accepted.digest {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "the installed program is not the release that was verified",
                ));
            }
            Ok(accepted)
        })
        .map_err(domain)?
        .await
        .map_err(domain)?
}

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "release channel")
}

/// The package is fetched directly from the installer-pinned HTTPS channel through rtk-net.
/// Acceptance commits before installation; a failed install can retry the exact accepted
/// package without weakening the rollback floor. No code is loaded from the broker.
pub async fn refresh(
    state: &Path,
    configuration: &Path,
    destination: &Path,
) -> Result<rtk_kt::ReleaseArtifact> {
    let configuration = configuration.to_owned();
    let pool = crate::custody::pool()?;
    let config: ReleaseConfiguration = pool
        .submit(move || -> Result<_> {
            let metadata = std::fs::metadata(&configuration)?;
            if metadata.len() > 256 * 1024 {
                return Err(Error::malformed("release configuration size"));
            }
            rtk_codec::from_slice_with_limits(
                &std::fs::read(configuration)?,
                rtk_codec::Limits {
                    max_size: 256 * 1024,
                    max_depth: 32,
                    max_seq_len: 4096,
                },
            )
            .map_err(|_| Error::malformed("release configuration"))
        })
        .map_err(domain)?
        .await
        .map_err(domain)??;
    let destination_url = rtk_net::Destination::parse(&config.endpoint).map_err(domain)?;
    if destination_url.protocol() != rtk_net::Protocol::Https
        || config.ca.is_empty()
        || config.ca.len() > 8
        || config.addresses.len() > 16
    {
        return Err(Error::malformed("release HTTPS channel"));
    }
    let clock: Arc<dyn Clock> = Arc::new(rtk_env::SystemClock);
    let internal = if config.addresses.is_empty() {
        Vec::new()
    } else {
        vec![(
            destination_url.origin().as_str().to_owned(),
            config.addresses.clone(),
        )]
    };
    let network = rtk_net::Network::https(
        std::slice::from_ref(&config.endpoint),
        &config.ca,
        &internal,
        clock.clone(),
    )
    .map_err(domain)?;
    let response = network
        .send(
            rtk_net::HttpRequest::new(
                http::Method::GET,
                destination_url,
                zeroize::Zeroizing::new(Vec::new()),
            ),
            rtk_net::Limits {
                // At least 256 KiB/s for the maximum package, plus connection overhead.
                absolute: rtk_types::DurationMs::from_mins(5),
                response_bytes: 64 * 1024 * 1024,
                ..Default::default()
            },
            rtk_net::SendProgress::default(),
        )
        .await
        .map_err(domain)?;
    if response.status != http::StatusCode::OK {
        return Err(Error::refused(
            Outcome::TargetUnavailable,
            "release channel response",
        ));
    }
    let state = state.to_owned();
    let destination = destination.to_owned();
    let now = clock.now();
    pool.submit(move || -> Result<_> {
        let package: ReleasePackage = rtk_codec::from_slice_with_limits(
            &response.body,
            rtk_codec::Limits {
                max_size: 64 * 1024 * 1024,
                max_depth: 32,
                max_seq_len: 64 * 1024 * 1024,
            },
        )
        .map_err(|_| Error::malformed("release package"))?;
        if package.rotations.len() > 32 {
            return Err(Error::malformed("release rotations"));
        }
        #[cfg(windows)]
        rtk_ipc::ensure_secure_socket_dir(&state)?;
        #[cfg(not(windows))]
        std::fs::create_dir_all(&state)?;
        let mut channel =
            rtk_kt::ReleaseChannel::open(state.join("release.db"), config.trust).map_err(domain)?;
        if channel.accepted().map_err(domain)?.is_none() {
            let installer = channel
                .installed_artifact()
                .map_err(domain)?
                .or(config.installer_artifact);
            if let Some(installer) = installer {
                if destination.exists() {
                    let metadata = std::fs::metadata(&destination)?;
                    if !metadata.is_file()
                        || metadata.len() > 64 * 1024 * 1024
                        || rtk_crypto::sha256(&std::fs::read(&destination)?) != installer.digest
                    {
                        return Err(Error::refused(
                            Outcome::PolicyDenied,
                            "installed artifact does not match installer pin",
                        ));
                    }
                }
                channel.pin_installer_artifact(&installer).map_err(domain)?;
            } else if destination.exists() {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "existing installation needs its installer artifact pin",
                ));
            }
        }
        for (next, signatures) in &package.rotations {
            channel.rotate(next, signatures).map_err(domain)?;
        }
        channel
            .accept(&package.update, &package.artifact, now)
            .map_err(domain)?;
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut pending = tempfile::NamedTempFile::new_in(parent)?;
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        pending.write_all(&package.artifact)?;
        #[cfg(unix)]
        pending
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))?;
        pending.as_file().sync_all()?;
        pending.persist(&destination).map_err(|e| e.error)?;
        rtk_crypto::private_fs::sync_directory(parent)?;
        Ok(package.update.artifact)
    })
    .map_err(domain)?
    .await
    .map_err(domain)?
}
