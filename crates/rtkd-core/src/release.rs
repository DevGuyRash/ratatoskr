//! Native release-channel refresh and verified installation (PRD §7.8; spec 05 §7.8).
use crate::{Error, Result};
use rtk_env::Clock;
use rtk_types::{HasOutcome, Outcome};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

/// The release signers' list and the evidence they reviewed for each operator (§25 A2).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub list: rtk_kt::WitnessList,
    pub members: Vec<rtk_kt::CuratedPoolMember>,
}

/// Installer-delivered public trust, independent of the broker and its update surface.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseConfiguration {
    pub trust: rtk_kt::ReleaseTrust,
    /// Absent on private channels and older installers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis: Option<Genesis>,
    /// Public release descriptor delivered by the signed installer, before update state exists.
    pub installer_artifact: Option<rtk_kt::ReleaseArtifact>,
    pub endpoint: String,
    pub ca: Vec<Vec<u8>>,
    pub addresses: Vec<IpAddr>,
}

/// The release signers' conformance record, beside an installation's `release.db`.
pub(crate) const CONFORMANCE: &str = "conformance.rce";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleasePackage {
    pub update: rtk_kt::ReleaseUpdate,
    pub rotations: Vec<(rtk_kt::ReleaseSignerSet, Vec<rtk_kt::ReleaseSignature>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trust_changes: Vec<rtk_kt::TrustChange>,
    /// As in [`ReleaseRecord`]: installations that skipped releases need another proof each.
    pub consistency: BTreeMap<u64, Vec<u8>>,
    #[serde(with = "serde_bytes")]
    pub artifact: Vec<u8>,
    /// The signers' record of what this build's custodian earns on an ordinary install (§25 F2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conformance: Option<rtk_sdk::installation::ConformanceRecord>,
}

/// The largest package, and so the largest executable, the channel delivers.
pub(crate) const MAX_PACKAGE: usize = 512 * 1024 * 1024;
/// What the release's signers, log and witnesses say about an artifact delivered beside it, for an
/// installer that is given both as files.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleaseRecord {
    pub update: rtk_kt::ReleaseUpdate,
    pub rotations: Vec<(rtk_kt::ReleaseSignerSet, Vec<rtk_kt::ReleaseSignature>)>,
    /// Every change of the log or its witnesses there was, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trust_changes: Vec<rtk_kt::TrustChange>,
    /// The proof that the log grew from an earlier head, by that head's size: an installation may
    /// have seen any release before this one last.
    pub consistency: BTreeMap<u64, Vec<u8>>,
}

/// A tier C listing as the release channel hands it over (§17.1, §25 E2): what was tested, that the
/// release signers signed it and the log has it, and every change of signers up to then.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListingRecord {
    pub listing: rtk_adapters::pty::TierCListing,
    pub release: rtk_kt::TestedListing,
    pub rotations: Vec<(rtk_kt::ReleaseSignerSet, Vec<rtk_kt::ReleaseSignature>)>,
}
impl ListingRecord {
    /// The signers in force, where `first` is the set the channel names.
    pub fn signers(&self, first: &rtk_kt::ReleaseSignerSet) -> Result<rtk_kt::ReleaseSignerSet> {
        if self.rotations.len() > 32 {
            return Err(Error::malformed("release rotations"));
        }
        in_force(first, &self.rotations)
    }
}

/// The signers after `rotations`, each of which the ones before it allowed.
pub(crate) fn in_force(
    first: &rtk_kt::ReleaseSignerSet,
    rotations: &[(rtk_kt::ReleaseSignerSet, Vec<rtk_kt::ReleaseSignature>)],
) -> Result<rtk_kt::ReleaseSignerSet> {
    let mut signers = first.clone();
    for (next, signatures) in rotations {
        signers.accept_rotation(next, signatures).map_err(domain)?;
        signers = next.clone();
    }
    Ok(signers)
}

/// Read a small public file of the release channel.
pub(crate) fn read_public<T: Serialize + serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    const MAX: usize = 256 * 1024;
    if std::fs::metadata(path)?.len() > MAX as u64 {
        return Err(Error::malformed("release file size"));
    }
    rtk_codec::from_slice_with_limits(
        &std::fs::read(path)?,
        rtk_codec::Limits {
            max_size: MAX,
            max_depth: 32,
            max_seq_len: 4096,
        },
    )
    .map_err(|_| Error::malformed("release file"))
}

/// A release that was installed, and what it was checked against.
#[derive(Clone, Debug, Serialize)]
pub struct Verified {
    #[serde(flatten)]
    pub artifact: rtk_kt::ReleaseArtifact,
    pub evidence: rtk_kt::ReleaseEvidence,
    /// The log that this installation trusts from now on, where the release changed that.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_trust: Option<String>,
}
impl Verified {
    /// The same in words, as of `now`.
    pub fn describe(&self, now: rtk_types::Timestamp) -> String {
        let evidence = &self.evidence;
        let keys: Vec<_> = evidence
            .signers
            .iter()
            .map(|key| data_encoding::HEXLOWER.encode(&key.to_bytes()[..8]))
            .collect();
        let changed = self.new_trust.as_ref().map_or_else(String::new, |origin| {
            format!(
                "The release signers changed what this installation trusts: the log is now \
                 {origin:?}.\n"
            )
        });
        format!(
            "{changed}Release {}: signed by {} release signers ({}), {} required. Logged as entry {}, \
             which {} confirmed at most {} minutes ago.",
            self.artifact.version,
            keys.len(),
            keys.join(", "),
            evidence.threshold,
            evidence.log_size,
            evidence.witnesses.join(" and "),
            now.saturating_since(evidence.witnessed_at)
                .as_millis()
                .div_ceil(60_000),
        )
    }
}

/// [`accept`] for a release handed over as files. Exactly the artifact accepted last needs no new
/// proof there, so that an installation can be tried again. A download gets no such leave: a
/// server that keeps offering the installed release has to show that it still is the newest.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) fn accept_file(
    channel: &mut rtk_kt::ReleaseChannel,
    given: &rtk_kt::ReleaseTrust,
    record: &ReleaseRecord,
    artifact: &[u8],
    now: rtk_types::Timestamp,
) -> Result<()> {
    follow(channel, given, record, now)?;
    if channel.accepted().map_err(domain)?.is_some_and(|accepted| {
        accepted == record.update.artifact && accepted.digest == rtk_crypto::sha256(artifact)
    }) {
        return Ok(());
    }
    accept_followed(channel, record, artifact, now).map(|_| ())
}

/// The one rule for what may be installed (§7.8): the threshold of the signers in force, a fresh
/// witnessed head of the release log whose last entry is the release, and no version older than
/// the accepted one without a signed downgrade. Accepting it moves the rollback floor.
pub(crate) fn accept(
    channel: &mut rtk_kt::ReleaseChannel,
    given: &rtk_kt::ReleaseTrust,
    record: &ReleaseRecord,
    artifact: &[u8],
    now: rtk_types::Timestamp,
) -> Result<rtk_kt::ReleaseEvidence> {
    follow(channel, given, record, now)?;
    accept_followed(channel, record, artifact, now)
}

/// [`accept`], once the changes in `record` are in force.
fn accept_followed(
    channel: &mut rtk_kt::ReleaseChannel,
    record: &ReleaseRecord,
    artifact: &[u8],
    now: rtk_types::Timestamp,
) -> Result<rtk_kt::ReleaseEvidence> {
    let mut update = record.update.clone();
    if let Some(seen) = channel.log_size().map_err(domain)?
        && let Some(proof) = record.consistency.get(&seen)
    {
        update.consistency_proof = proof.to_vec();
    }
    channel.accept(&update, artifact, now).map_err(domain)
}

/// Take on the changes of signers, log and witnesses that `record` carries and the signers in
/// force authorized (§7.8, §25 A2). The rotations come first, so that a signer who was removed no
/// longer counts for a change of the trust. Afterwards `given`, the trust that the installer's
/// file names, has to be one this installation has come to by itself: a new file alone moves
/// nobody to another trust.
fn follow(
    channel: &mut rtk_kt::ReleaseChannel,
    given: &rtk_kt::ReleaseTrust,
    record: &ReleaseRecord,
    now: rtk_types::Timestamp,
) -> Result<()> {
    if record.rotations.len() > 32 || record.trust_changes.len() > 32 {
        return Err(Error::malformed("release rotations or trust changes"));
    }
    for (next, signatures) in &record.rotations {
        channel.rotate(next, signatures).map_err(domain)?;
    }
    for change in &record.trust_changes {
        channel.change_trust(change, now).map_err(domain)?;
    }
    if !channel.has_trusted(given).map_err(domain)? {
        return Err(Error::denied(
            "the release trust given is not the one pinned here, and no change that the release signers signed leads to it",
        ));
    }
    Ok(())
}

/// The channel at `database` under the trust it holds, or under `first` if it holds none.
pub(crate) fn open(
    database: &Path,
    first: &rtk_kt::ReleaseTrust,
) -> Result<rtk_kt::ReleaseChannel> {
    if let Some(channel) = rtk_kt::ReleaseChannel::reopen(database).map_err(domain)? {
        return Ok(channel);
    }
    rtk_kt::ReleaseChannel::open(database, first.clone()).map_err(domain)
}

/// Check that `destination` still holds the release its channel accepted (PRD §25 B2): the
/// program was verified before it was written, and nothing replaced it since.
pub async fn installed(state: &Path, destination: &Path) -> Result<rtk_kt::ReleaseArtifact> {
    let image = destination.to_owned();
    holds(state, destination, image).await
}

/// The release at `destination` as a copy in memory that nobody can change any more, checked there. It
/// runs from `/proc/self/fd` while the file is open, so what starts is what was verified. `None` where
/// this system runs no program from memory.
#[cfg(target_os = "linux")]
pub(crate) async fn sealed(state: &Path, destination: &Path) -> Result<Option<std::fs::File>> {
    use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
    use std::os::fd::AsRawFd;
    let source = destination.to_owned();
    let copy = crate::custody::pool()?
        .submit(move || -> Result<Option<std::fs::File>> {
            let flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
            let memory = match memfd_create("rtk-gateway", flags | MemfdFlags::EXEC) {
                // Before Linux 6.3 there is no such flag, and every one can run.
                Err(rustix::io::Errno::INVAL) => memfd_create("rtk-gateway", flags),
                other => other,
            };
            let Ok(memory) = memory else {
                return Ok(None);
            };
            let mut memory = std::fs::File::from(memory);
            let mut program = std::fs::File::open(source)?;
            std::io::copy(&mut program, &mut memory)?;
            fcntl_add_seals(
                &memory,
                SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
            )
            .map_err(std::io::Error::from)?;
            Ok(Some(memory))
        })
        .map_err(domain)?
        .await
        .map_err(domain)??;
    let Some(copy) = copy else {
        return Ok(None);
    };
    let image = format!("/proc/self/fd/{}", copy.as_raw_fd()).into();
    holds(state, destination, image).await?;
    Ok(Some(copy))
}

/// Check that the program now running as `process`, started from `destination`, is that release.
/// The file was checked by its path, and something may have taken its place before it started.
pub async fn started(state: &Path, destination: &Path, process: Option<u32>) -> Result<()> {
    // Linux names the very file a process runs. Elsewhere its place is read again.
    let image = match process {
        Some(process) if cfg!(target_os = "linux") => format!("/proc/{process}/exe").into(),
        _ => destination.to_owned(),
    };
    holds(state, destination, image).await.map(|_| ())
}

async fn holds(
    state: &Path,
    destination: &Path,
    image: PathBuf,
) -> Result<rtk_kt::ReleaseArtifact> {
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
            if rtk_crypto::sha256(&std::fs::read(&image)?) != accepted.digest {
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

/// Keep the record that came with the installed release, or none if it came without.
fn keep_conformance(
    records: &Path,
    conformance: Option<&rtk_sdk::installation::ConformanceRecord>,
) -> Result<()> {
    let path = records.join(CONFORMANCE);
    let Some(conformance) = conformance else {
        return match std::fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        };
    };
    use std::io::Write;
    let mut pending = tempfile::NamedTempFile::new_in(records)?;
    pending.write_all(&rtk_codec::to_vec(conformance).map_err(domain)?)?;
    pending.as_file().sync_all()?;
    pending.persist(path).map_err(|error| error.error)?;
    Ok(())
}

/// One installation's release records, held by the only process that may change it. Accepting a
/// release, putting its program in place and running it are one step to every other update:
/// otherwise an update that accepted an older release could put it over a newer one.
pub(crate) struct Held {
    state: PathBuf,
    /// The lock ends when the last clone closes, or with the process.
    lock: Arc<std::fs::File>,
}

/// Hold the records in `state`, or refuse because another process does.
pub(crate) fn hold(state: &Path) -> Result<Held> {
    #[cfg(windows)]
    rtk_ipc::ensure_secure_socket_dir(state)?;
    #[cfg(not(windows))]
    std::fs::create_dir_all(state)?;
    // The file stays: another process may be about to lock it, and a new one would be another lock.
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    // Whoever can open it can hold it.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let lock = options.open(state.join("release.lock"))?;
    match lock.try_lock() {
        Ok(()) => Ok(Held {
            state: state.to_owned(),
            lock: Arc::new(lock),
        }),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::refused(
            Outcome::Overloaded,
            "another update of this installation is running",
        )),
        Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
    }
}

/// The package is fetched directly from the installer-pinned HTTPS channel through rtk-net.
/// Acceptance commits before installation; a failed install can retry the exact accepted
/// package without weakening the rollback floor. No code is loaded from the broker.
pub(crate) async fn refresh(
    held: &Held,
    configuration: &Path,
    destination: &Path,
) -> Result<Verified> {
    prepare(held, configuration, destination).await?.put().await
}

/// A release that was fetched and checked, and lies beside the file it will replace. Until
/// [`Prepared::put`], what is installed goes on running.
pub(crate) struct Prepared {
    pending: tempfile::NamedTempFile,
    destination: PathBuf,
    verified: Verified,
    state: PathBuf,
    conformance: Option<rtk_sdk::installation::ConformanceRecord>,
    /// No other update of this installation runs in between.
    _lock: Arc<std::fs::File>,
}
impl Prepared {
    /// Put the release in place.
    pub(crate) async fn put(self) -> Result<Verified> {
        crate::custody::pool()?
            .submit(move || {
                self.pending
                    .persist(&self.destination)
                    .map_err(|e| e.error)?;
                rtk_crypto::private_fs::sync_directory(directory(&self.destination))?;
                keep_conformance(&self.state, self.conformance.as_ref())?;
                Ok(self.verified)
            })
            .map_err(domain)?
            .await
            .map_err(domain)?
    }
}
fn directory(file: &Path) -> &Path {
    file.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Fetch what the channel offers and check it as [`refresh`] does, without replacing anything.
pub(crate) async fn prepare(
    held: &Held,
    configuration: &Path,
    destination: &Path,
) -> Result<Prepared> {
    let configuration = configuration.to_owned();
    let pool = crate::custody::pool()?;
    let config: ReleaseConfiguration = pool
        .submit(move || read_public(&configuration))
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
                absolute: rtk_types::DurationMs::from_mins(35),
                response_bytes: MAX_PACKAGE,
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
    let state = held.state.clone();
    // The pool finishes this even when the caller goes away, so it keeps the lock as well.
    let lock = held.lock.clone();
    let destination = destination.to_owned();
    let now = clock.now();
    pool.submit(move || -> Result<_> {
        let package: ReleasePackage = rtk_codec::from_slice_with_limits(
            &response.body,
            rtk_codec::Limits {
                max_size: MAX_PACKAGE,
                max_depth: 32,
                max_seq_len: MAX_PACKAGE,
            },
        )
        .map_err(|_| Error::malformed("release package"))?;
        let mut channel = open(&state.join("release.db"), &config.trust)?;
        let before = channel.trust().clone();
        if channel.accepted().map_err(domain)?.is_none() {
            let installer = channel
                .installed_artifact()
                .map_err(domain)?
                .or(config.installer_artifact);
            if let Some(installer) = installer {
                if destination.exists() {
                    let metadata = std::fs::metadata(&destination)?;
                    if !metadata.is_file()
                        || metadata.len() > MAX_PACKAGE as u64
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
        } else if destination.exists()
            && !channel
                .wrote(&rtk_crypto::sha256(&std::fs::read(&destination)?))
                .map_err(domain)?
        {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "the file to replace was not written by an update; move it away first",
            ));
        }
        let ReleasePackage {
            update,
            rotations,
            trust_changes,
            consistency,
            artifact,
            conformance,
        } = package;
        let record = ReleaseRecord {
            update,
            rotations,
            trust_changes,
            consistency,
        };
        let evidence = accept(&mut channel, &config.trust, &record, &artifact, now)?;
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Process,
            "release accepted before replacing the installed file"
        );
        rtk_env::failpoint!("release.accepted").map_err(domain)?;
        let mut pending = tempfile::NamedTempFile::new_in(directory(&destination))?;
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        pending.write_all(&artifact)?;
        #[cfg(unix)]
        pending
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))?;
        pending.as_file().sync_all()?;
        channel
            .record_written(record.update.artifact.digest)
            .map_err(domain)?;
        Ok(Prepared {
            pending,
            verified: Verified {
                artifact: record.update.artifact,
                evidence,
                new_trust: (*channel.trust() != before).then(|| channel.trust().origin.clone()),
            },
            destination,
            state,
            conformance,
            _lock: lock,
        })
    })
    .map_err(domain)?
    .await
    .map_err(domain)?
}
