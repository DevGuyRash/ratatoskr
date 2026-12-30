//! Publication of signed operator changes in a release record log (PRD §3.8, §7.8).
use crate::{BrokerError, BrokerKeys, BrokerResult, OperatorInclusion};
use bytes::Bytes;
use rtk_kt::{CheckpointNote, LogHead, RecordLog, SqliteStore};
use std::{
    path::Path,
    sync::{Mutex, RwLock},
};

/// What the release operator gives the broker, including proofs for returning monitors.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct OperatorRelease {
    pub inclusion: OperatorInclusion,
    pub consistency: std::collections::BTreeMap<u64, Vec<u8>>,
}

impl OperatorRelease {
    /// The private release line of a broker with this pinned signing key.
    pub fn private_origin(key: &rtk_crypto::VerifyingKey) -> String {
        format!(
            "rtk.broker/releases/{}",
            data_encoding::HEXLOWER.encode(&key.to_bytes())
        )
    }
}

pub(crate) struct Publication {
    pub(crate) consistency: std::collections::BTreeMap<u64, Vec<u8>>,
    pub(crate) local: Option<Local>,
    proof: RwLock<Option<Bytes>>,
}

pub(crate) struct Local {
    log: Mutex<RecordLog<SqliteStore>>,
    pub(crate) inclusion: OperatorInclusion,
}

impl Publication {
    pub(crate) fn open(
        state: &Path,
        keys: &BrokerKeys,
        digest: [u8; 32],
        supplied: Option<OperatorRelease>,
        witnessed: bool,
        now: rtk_types::Timestamp,
    ) -> BrokerResult<Self> {
        let retained = state.join("operator-release.rce");
        let previous = match std::fs::read(&retained) {
            Ok(bytes) => Some(rtk_codec::from_slice::<OperatorInclusion>(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(BrokerError::Config(e.to_string())),
        };
        if let Some(OperatorRelease {
            inclusion,
            consistency,
        }) = supplied
        {
            let head = inclusion.checkpoint.head();
            if head.origin != inclusion.origin
                || rtk_kt::verify_inclusion(
                    head,
                    inclusion.log_index,
                    &digest,
                    &inclusion.inclusion_proof,
                )
                .is_err()
                || previous.is_some_and(|old| {
                    old.origin == inclusion.origin
                        && (inclusion.log_index < old.log_index
                            || head.size < old.checkpoint.head().size
                            || (head.size == old.checkpoint.head().size
                                && head != old.checkpoint.head()))
                })
            {
                return Err(BrokerError::Config(
                    "invalid or superseded operator statement inclusion".into(),
                ));
            }
            let bytes = rtk_codec::to_vec(&inclusion)?;
            crate::witnessing::persist(&retained, &bytes)?;
            return Ok(Self {
                consistency,
                local: None,
                proof: RwLock::new(Some(bytes.into())),
            });
        }
        if previous.is_some() {
            return Err(BrokerError::Config(
                "the operator statement requires its release log inclusion".into(),
            ));
        }
        // A private deployment runs its own line. Reuse only the last declaration:
        // returning to an earlier policy must append a new event.
        let origin = OperatorRelease::private_origin(&keys.verifying_key());
        let store = SqliteStore::open(state.join("operator-log.db"))?;
        let mut log = RecordLog::open(origin.clone(), store)?;
        let head = log.head();
        let log_index = match head.size.checked_sub(1) {
            Some(last)
                if rtk_kt::verify_inclusion(&head, last, &digest, &log.inclusion(last)?)
                    .is_ok() =>
            {
                last
            }
            _ => log.append(digest.to_vec())?,
        };
        let inclusion = OperatorInclusion {
            origin,
            checkpoint: log.checkpoint(keys.kt_log())?,
            log_index,
            inclusion_proof: log.inclusion(log_index)?,
        };
        let local = Local {
            log: Mutex::new(log),
            inclusion,
        };
        let publication = Self {
            consistency: Default::default(),
            local: Some(local),
            proof: RwLock::new(None),
        };
        if !witnessed && let Some(local) = &publication.local {
            // A host date never counts as an independent witness.
            let host = keys.kt_host();
            let note = &local.inclusion.checkpoint;
            let date = rtk_kt::Cosignature::sign(host, note, now)?;
            publication
                .publish(note.with_signature(date.to_note_signature(&host.public_key()))?)?;
        }
        Ok(publication)
    }

    pub(crate) fn publish(&self, checkpoint: CheckpointNote) -> BrokerResult<()> {
        if let Some(local) = &self.local {
            let bytes = rtk_codec::to_vec(&OperatorInclusion {
                checkpoint,
                ..local.inclusion.clone()
            })?;
            *self.proof.write().unwrap_or_else(|e| e.into_inner()) = Some(bytes.into());
        }
        Ok(())
    }

    pub(crate) fn proof(&self) -> Option<Bytes> {
        self.proof.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Local {
    pub(crate) fn consistency(&self, old: &LogHead) -> BrokerResult<Vec<u8>> {
        Ok(self
            .log
            .lock()
            .map_err(|_| BrokerError::Failed("operator log lock"))?
            .consistency(old)?)
    }
}
