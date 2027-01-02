//! The files a machine's operator writes for the programs that read them, in JSON (PRD §3.8, §5,
//! §7.6, §16, §19).
//!
//! The programs read canonical RCE. An operator reads and edits the same value as JSON, in which
//! a byte string is `base64:…`. A file replaces the one in use only after the program that reads
//! it has loaded it and accepted what it says, and only while the one in use is still the one the
//! operator read.
use crate::{Error, Result};
use rtk_types::{HasOutcome, Outcome};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    io::Read,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// Runs of bytes at least this long are shown as text. Keys and digests are 32 bytes.
const BYTE_STRING: usize = 16;
const PREFIX: &str = "base64:";
const MAX_FILE: usize = 1024 * 1024;
const UNREADABLE: &str = "the file does not hold what its programs read; write a whole new value";
const CHANGED: &str = "the file changed since it was read; show it again";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorFile {
    /// The original dedicated pair server, roles and eligible successors (§18.4).
    PairService,
    /// The key-transparency log, VRF key and witnesses this machine trusts.
    KtTrust,
    /// Where the daemon watches its principal's key-transparency entry and the operator's
    /// statements.
    Monitoring,
    /// The relay an anonymous fetch goes through, and whom it trusts for it.
    PublicFetch,
    /// The published proof a relayed fetch is checked against, renewed every day.
    PublicFetchProof,
    /// The internal addresses at which an identity authority reaches key-status sources.
    MonitorNetwork,
    /// The WASM modules of this endpoint, with their budgets and network.
    Extensions,
    /// The header policy of a broker.
    MetadataExtension,
    /// The destinations and database of a custodian.
    CustodianNetwork,
    /// The witnesses a broker publishes its journal heads to, named by its `witnessing` setting.
    JournalWitnessing,
}

/// What `show` prints and `write` takes back.
#[derive(Clone, Debug, PartialEq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shown {
    /// SHA-256 of the file this was read from, in hex; `null` when there is none. A write that
    /// names another file than the one in place changes nothing.
    pub digest: Option<String>,
    /// `null` when there is no file, or none that these programs can read.
    pub value: Value,
    /// Why there is no value although there is a file. A whole new value written with this
    /// `digest` takes its place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<String>,
}

/// The only writer of one file among the programs that take this lock, from the moment it reads
/// the file to the moment it replaces it.
pub(crate) struct Writer {
    path: PathBuf,
    /// Unlocked when it closes. The lock file stays, so that no two writers lock different ones.
    _lock: std::fs::File,
}
impl Writer {
    /// Wait for the file at `path`, whose directory exists. A link is refused: replacing it would
    /// put a file in its place and leave what it leads to as it was.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        if std::fs::symlink_metadata(path).is_ok_and(|held| !held.is_file()) {
            return Err(Error::denied("an operator file must be a regular file"));
        }
        let mut name = path
            .file_name()
            .ok_or_else(|| Error::malformed("operator file name"))?
            .to_owned();
        name.push(".lock");
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(path.with_file_name(name))?;
        lock.lock()?;
        Ok(Self {
            path: path.to_owned(),
            _lock: lock,
        })
    }

    pub(crate) fn read(&self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        read(&self.path)
    }

    /// Move `candidate` into place if the file there still holds `expected`.
    pub(crate) fn replace(
        &self,
        expected: Option<&[u8]>,
        candidate: tempfile::TempPath,
        changed: &'static str,
    ) -> Result<()> {
        if self.read()?.as_ref().map(|held| held.as_slice()) != expected {
            return Err(Error::refused(Outcome::CasConflict, changed));
        }
        candidate
            .persist(&self.path)
            .map_err(|error| Error::from(error.error))
    }
}

/// The file at `path`, and no more of it than any program here accepts.
pub(crate) fn read(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match std::fs::File::open(path) {
        Ok(file) => {
            let mut bytes = Zeroizing::new(Vec::new());
            file.take(MAX_FILE as u64 + 1).read_to_end(&mut bytes)?;
            Ok(Some(bytes))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn digest(bytes: Option<&[u8]>) -> Option<String> {
    bytes.map(|bytes| data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(bytes)))
}

fn directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

impl OperatorFile {
    /// The name the reading program looks for in its state directory.
    pub fn name(self) -> &'static str {
        match self {
            Self::PairService => "pair-service.rce",
            Self::KtTrust => "kt-trust.rce",
            Self::Monitoring => crate::monitoring::FILE,
            Self::PublicFetch => rtk_sdk::public_fetch::FILE,
            Self::PublicFetchProof => "public-fetch-proof.rce",
            Self::MonitorNetwork => crate::roles::MONITOR_NETWORK_FILE,
            Self::Extensions => crate::extension::FILE,
            Self::MetadataExtension => crate::extension::METADATA_FILE,
            Self::CustodianNetwork => crate::custody::NETWORK_FILE,
            Self::JournalWitnessing => "journal-witnessing.rce",
        }
    }

    /// Where the programs of the daemon whose state is `state_dir` look for the file.
    pub fn path(self, state_dir: &Path) -> std::path::PathBuf {
        match self {
            // The daemon's own broker.
            Self::MetadataExtension => state_dir.join("broker").join(self.name()),
            _ => state_dir.join(self.name()),
        }
    }

    /// The file at `path`, as an operator reads it.
    pub fn show(self, path: &Path) -> Result<Shown> {
        let bytes = read(path)?;
        let (value, unreadable) = match &bytes {
            None => (Value::Null, None),
            Some(bytes) => match self.value(bytes) {
                Ok(value) => (value, None),
                // It can still be replaced, and only by who has seen that it is broken.
                Err(error) if error.outcome() == Outcome::Malformed => {
                    (Value::Null, Some(UNREADABLE.to_owned()))
                }
                Err(error) => return Err(error),
            },
        };
        Ok(Shown {
            digest: digest(bytes.as_ref().map(|bytes| bytes.as_slice())),
            value,
            unreadable,
        })
    }

    fn value(self, bytes: &[u8]) -> Result<Value> {
        let mut value = match self {
            Self::PairService => decoded::<rtk_sdk::pair_service::PairService>(bytes),
            Self::KtTrust => decoded::<rtk_sdk::KtTrust>(bytes),
            Self::Monitoring => decoded::<crate::monitoring::MonitoringConfiguration>(bytes),
            #[cfg(feature = "ohttp")]
            Self::PublicFetch => decoded::<rtk_sdk::public_fetch::PublicFetchConfig>(bytes),
            #[cfg(feature = "ohttp")]
            Self::PublicFetchProof => decoded::<rtk_sdk::public_fetch::PublicFetchProof>(bytes),
            #[cfg(not(feature = "ohttp"))]
            Self::PublicFetch | Self::PublicFetchProof => return Err(absent()),
            Self::MonitorNetwork => decoded::<crate::roles::AuthorityMonitorNetwork>(bytes),
            Self::Extensions => decoded::<crate::extension::EndpointProvision>(bytes),
            Self::MetadataExtension => decoded::<crate::extension::BrokerProvision>(bytes),
            Self::CustodianNetwork => decoded::<crate::custody::NetworkProvision>(bytes),
            Self::JournalWitnessing => decoded::<rtk_broker::witnessing::JournalWitnessing>(bytes),
        }?;
        bytes_to_text(&mut value);
        Ok(value)
    }

    /// Replace the file `shown` was read from with its value, once its reader accepts it.
    pub fn write(self, path: &Path, shown: Shown) -> Result<()> {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        self.require_own(path)?;
        let mut value = shown.value;
        text_to_bytes(&mut value)?;
        let bytes = match self {
            Self::PairService => encoded::<rtk_sdk::pair_service::PairService>(value),
            Self::KtTrust => encoded::<rtk_sdk::KtTrust>(value),
            Self::Monitoring => encoded::<crate::monitoring::MonitoringConfiguration>(value),
            #[cfg(feature = "ohttp")]
            Self::PublicFetch => encoded::<rtk_sdk::public_fetch::PublicFetchConfig>(value),
            #[cfg(feature = "ohttp")]
            Self::PublicFetchProof => encoded::<rtk_sdk::public_fetch::PublicFetchProof>(value),
            #[cfg(not(feature = "ohttp"))]
            Self::PublicFetch | Self::PublicFetchProof => return Err(absent()),
            Self::MonitorNetwork => encoded::<crate::roles::AuthorityMonitorNetwork>(value),
            Self::Extensions => encoded::<crate::extension::EndpointProvision>(value),
            Self::MetadataExtension => encoded::<crate::extension::BrokerProvision>(value),
            Self::CustodianNetwork => encoded::<crate::custody::NetworkProvision>(value),
            Self::JournalWitnessing => encoded::<rtk_broker::witnessing::JournalWitnessing>(value),
        }?;
        std::fs::create_dir_all(directory(path))?;
        let writer = Writer::open(path)?;
        let held = writer.read()?;
        let held = held.as_ref().map(|held| held.as_slice());
        if digest(held) != shown.digest {
            return Err(Error::refused(Outcome::CasConflict, CHANGED));
        }
        self.replace(&writer, held, &bytes)
    }

    /// An installed service takes the administrator's copy of some files at every start. A change
    /// to the service's own copy would be gone then, so it is refused.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    fn require_own(self, path: &Path) -> Result<()> {
        let kind = match self {
            Self::KtTrust => "kt-trust",
            Self::CustodianNetwork => "network",
            _ => return Ok(()),
        };
        let directory = directory(path);
        let directory = rtk_crypto::private_fs::canonical(directory).unwrap_or(directory.into());
        if crate::service::Service::of_state(&directory)
            .is_some_and(|service| service.configured(kind, "rce").exists())
        {
            return Err(Error::denied(
                "the administrator's copy in /etc/ratatoskr replaces this file at every start; change it with `rtk install --system`, run as root",
            ));
        }
        Ok(())
    }

    /// Put `bytes` in the place of `held` after the reading program loaded them from beside it.
    pub(crate) fn replace(self, writer: &Writer, held: Option<&[u8]>, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_FILE {
            return Err(Error::malformed("operator file size"));
        }
        let parent = directory(&writer.path);
        let trial = tempfile::tempdir_in(parent)?;
        let candidate = trial.path().join(self.name());
        let mut file = rtk_crypto::private_fs::create(&candidate)?;
        std::io::Write::write_all(&mut file, bytes)?;
        file.sync_all()?;
        self.check(trial.path(), &candidate, held)?;
        writer.replace(held, tempfile::TempPath::try_from_path(candidate)?, CHANGED)?;
        rtk_crypto::private_fs::sync_directory(parent)?;
        Ok(())
    }

    /// Load the candidate as the program that reads it does at its start.
    fn check(self, directory: &Path, candidate: &Path, held: Option<&[u8]>) -> Result<()> {
        match self {
            // An operator who writes the pins by hand is shown no warning, so they must name
            // independent witnesses whatever else the reader accepts.
            Self::KtTrust => crate::read_trust_bundle(candidate)
                .and_then(|trust| {
                    trust
                        .witnesses
                        .validate_pins()
                        .map_err(|_| Outcome::PolicyDenied)
                })
                .map_err(|outcome| Error::refused(outcome, "key-transparency trust")),
            Self::PairService => {
                let pin: rtk_sdk::pair_service::PairService =
                    rtk_codec::from_slice(&std::fs::read(candidate)?)
                        .map_err(Error::unreadable("pair service"))?;
                if let Some(bytes) = held {
                    let installed = rtk_codec::from_slice(bytes)
                        .map_err(Error::unreadable("installed pair service"))?;
                    pin.check_reinstall(&installed).map_err(|error| {
                        Error::refused(error.outcome(), "Keep the original pair service and voters. Use the appointment procedure to change sequencers.")
                    })?;
                }
                pin.service.validate().and_then(|()| pin.plan()).map(drop)
                    .map_err(|error| Error::refused(error.outcome(), "Check the two distinct servers, the original roles, the linked device and the eligible replacements."))
            }
            Self::Monitoring => crate::monitoring::load(directory)?
                .ok_or_else(|| Error::malformed("monitoring configuration"))?
                .network()
                .map(drop),
            Self::PublicFetch | Self::PublicFetchProof => {
                #[cfg(feature = "ohttp")]
                return if self == Self::PublicFetch {
                    rtk_sdk::public_fetch::check(directory)
                } else {
                    rtk_sdk::public_fetch::check_proof(candidate)
                }
                .map_err(|error| Error::refused(error.outcome(), "public fetch"));
                #[cfg(not(feature = "ohttp"))]
                Err(absent())
            }
            Self::MonitorNetwork => crate::roles::monitor_network(directory).map(drop),
            Self::Extensions => crate::extension::check(directory),
            Self::MetadataExtension => crate::extension::load_broker_policy(directory).map(drop),
            Self::CustodianNetwork => crate::custody::check_network(directory),
            Self::JournalWitnessing => rtk_broker::witnessing::check(candidate)
                .map_err(|error| Error::refused(error.outcome(), "journal witnessing")),
        }
    }
}

#[cfg(not(feature = "ohttp"))]
fn absent() -> Error {
    Error::refused(Outcome::CapabilityAbsent, "public fetch relays")
}

fn decoded<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<Value> {
    let value: T = rtk_codec::from_slice_with_limits(
        bytes,
        rtk_codec::Limits {
            max_size: MAX_FILE,
            max_depth: 32,
            max_seq_len: 65536,
        },
    )
    .map_err(|_| Error::malformed("operator file"))?;
    serde_json::to_value(value).map_err(|_| Error::malformed("operator file"))
}

fn encoded<T: DeserializeOwned + Serialize>(value: Value) -> Result<Vec<u8>> {
    let value: T =
        serde_json::from_value(value).map_err(|_| Error::malformed("operator file fields"))?;
    rtk_codec::to_vec(&value).map_err(|_| Error::malformed("operator file"))
}

fn bytes_to_text(value: &mut Value) {
    match value {
        Value::Array(items) => {
            let bytes: Option<Vec<u8>> = items
                .iter()
                .map(|item| item.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                .collect();
            match bytes.filter(|bytes| bytes.len() >= BYTE_STRING) {
                Some(bytes) => {
                    let text = data_encoding::BASE64.encode(&bytes);
                    *value = Value::String(format!("{PREFIX}{text}"));
                }
                None => items.iter_mut().for_each(bytes_to_text),
            }
        }
        Value::Object(fields) => fields.values_mut().for_each(bytes_to_text),
        _ => {}
    }
}

fn text_to_bytes(value: &mut Value) -> Result<()> {
    match value {
        Value::String(text) => {
            if let Some(encoded) = text.strip_prefix(PREFIX) {
                let bytes = data_encoding::BASE64
                    .decode(encoded.as_bytes())
                    .map_err(|_| Error::malformed("operator file byte string"))?;
                *value = Value::Array(bytes.into_iter().map(Value::from).collect());
            }
            Ok(())
        }
        Value::Array(items) => items.iter_mut().try_for_each(text_to_bytes),
        Value::Object(fields) => fields.values_mut().try_for_each(text_to_bytes),
        _ => Ok(()),
    }
}
