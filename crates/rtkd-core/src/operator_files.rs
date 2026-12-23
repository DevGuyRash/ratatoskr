//! The files a machine's operator writes for the programs that read them, in JSON (PRD §3.8, §5,
//! §7.6, §16, §19).
//!
//! The programs read canonical RCE. An operator reads and edits the same value as JSON, in which
//! a byte string is `base64:…`. A file replaces the one in use only after the program that reads
//! it has loaded it and accepted what it says.
use crate::{Error, Result};
#[cfg(not(feature = "ohttp"))]
use rtk_types::Outcome;
use rtk_types::HasOutcome;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::path::Path;

/// Runs of bytes at least this long are shown as text. Keys and digests are 32 bytes.
const BYTE_STRING: usize = 16;
const PREFIX: &str = "base64:";
const MAX_FILE: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorFile {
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

impl OperatorFile {
    /// The name the reading program looks for in its state directory.
    pub fn name(self) -> &'static str {
        match self {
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
    pub fn show(self, path: &Path) -> Result<Value> {
        let bytes = std::fs::read(path)?;
        let mut value = match self {
            Self::KtTrust => decoded::<rtk_sdk::KtTrust>(&bytes),
            Self::Monitoring => decoded::<crate::monitoring::MonitoringConfiguration>(&bytes),
            #[cfg(feature = "ohttp")]
            Self::PublicFetch => decoded::<rtk_sdk::public_fetch::PublicFetchConfig>(&bytes),
            #[cfg(feature = "ohttp")]
            Self::PublicFetchProof => decoded::<rtk_sdk::public_fetch::PublicFetchProof>(&bytes),
            #[cfg(not(feature = "ohttp"))]
            Self::PublicFetch | Self::PublicFetchProof => return Err(absent()),
            Self::MonitorNetwork => decoded::<crate::roles::AuthorityMonitorNetwork>(&bytes),
            Self::Extensions => decoded::<crate::extension::EndpointProvision>(&bytes),
            Self::MetadataExtension => decoded::<crate::extension::BrokerProvision>(&bytes),
            Self::CustodianNetwork => decoded::<crate::custody::NetworkProvision>(&bytes),
            Self::JournalWitnessing => {
                decoded::<rtk_broker::witnessing::JournalWitnessing>(&bytes)
            }
        }?;
        bytes_to_text(&mut value);
        Ok(value)
    }

    /// Replace the file at `path` with `value`, once its reader accepts it.
    pub fn write(self, path: &Path, mut value: Value) -> Result<()> {
        text_to_bytes(&mut value)?;
        let bytes = match self {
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
            Self::JournalWitnessing => {
                encoded::<rtk_broker::witnessing::JournalWitnessing>(value)
            }
        }?;
        self.replace(path, &bytes)
    }

    /// Put `bytes` at `path` after the reading program loaded them from beside it.
    pub(crate) fn replace(self, path: &Path, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_FILE {
            return Err(Error::malformed("operator file size"));
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        let trial = tempfile::tempdir_in(parent)?;
        let candidate = trial.path().join(self.name());
        let mut file = rtk_crypto::private_fs::create(&candidate)?;
        std::io::Write::write_all(&mut file, bytes)?;
        file.sync_all()?;
        self.check(trial.path(), &candidate)?;
        std::fs::rename(&candidate, path)?;
        rtk_crypto::private_fs::sync_directory(parent)?;
        Ok(())
    }

    /// Load the candidate as the program that reads it does at its start.
    fn check(self, directory: &Path, candidate: &Path) -> Result<()> {
        match self {
            // An operator who writes the pins by hand is shown no warning, so they must name
            // independent witnesses whatever else the reader accepts.
            Self::KtTrust => crate::read_trust_bundle(candidate)
                .and_then(|trust| {
                    trust
                        .witnesses
                        .validate_pins()
                        .map_err(|_| rtk_types::Outcome::PolicyDenied)
                })
                .map_err(|outcome| Error::refused(outcome, "key-transparency trust")),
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
