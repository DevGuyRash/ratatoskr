//! Publication of signed operator changes in a release record log (PRD §3.8, §7.8).
use crate::{BrokerError, BrokerKeys, BrokerResult, OperatorEntry, OperatorInclusion};
use bytes::Bytes;
use rtk_kt::{CheckpointNote, LogHead, LogStore, RecordLog, SignedOperatorStatement, SqliteStore};
use std::{
    path::Path,
    sync::{Mutex, RwLock},
};

/// What the release operator gives the broker, including proofs for returning monitors.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct OperatorRelease {
    pub inclusion: OperatorInclusion,
    pub consistency: std::collections::BTreeMap<u64, Vec<u8>>,
    /// The entries before the statement, the latest [`OperatorRelease::EARLIER`] of them. The
    /// broker adds which are its own.
    #[serde(default)]
    pub earlier: Vec<OperatorEntry>,
}

impl OperatorRelease {
    /// How many entries before the statement in force are kept for monitors that were away. A
    /// statement that names a gateway key changes each day (§25 A4), so this is over a year.
    pub const EARLIER: usize = 512;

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
    earlier: Vec<OperatorEntry>,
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
        statement: &SignedOperatorStatement,
        supplied: Option<OperatorRelease>,
        witnessed: bool,
        now: rtk_types::Timestamp,
    ) -> BrokerResult<Self> {
        let digest = statement.statement.digest()?;
        let own = remember(state, statement, digest)?;
        let retained = state.join("operator-release.rce");
        let previous = match std::fs::read(&retained) {
            Ok(bytes) => Some(rtk_codec::from_slice::<OperatorInclusion>(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(BrokerError::Config(e.to_string())),
        };
        if let Some(OperatorRelease {
            inclusion,
            consistency,
            mut earlier,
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
            claim(&mut earlier, &own);
            return Ok(Self {
                consistency,
                local: None,
                earlier,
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
        let mut leaves = Vec::new();
        store.visit_leaves(&origin, &mut |leaf| {
            leaves.push(leaf.to_vec());
            Ok(())
        })?;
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
        let mut earlier = earlier_entries(&log, &leaves, log_index)?;
        claim(&mut earlier, &own);
        let local = Local {
            log: Mutex::new(log),
            inclusion,
        };
        let publication = Self {
            consistency: Default::default(),
            local: Some(local),
            earlier,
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

    /// The entries after `after` and before the statement in force, as many as one answer holds.
    pub(crate) fn earlier(&self, after: u64) -> &[OperatorEntry] {
        const PAGE: usize = 64;
        let from = self
            .earlier
            .partition_point(|entry| entry.log_index <= after);
        let rest = &self.earlier[from..];
        &rest[..rest.len().min(PAGE)]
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

/// The entries of `log` before `index`, the latest [`OperatorRelease::EARLIER`] of them, with their
/// proofs. `leaves` is what the log holds from its start.
pub fn earlier_entries<S: LogStore>(
    log: &RecordLog<S>,
    leaves: &[Vec<u8>],
    index: u64,
) -> Result<Vec<OperatorEntry>, rtk_kt::KtError> {
    let first = index.saturating_sub(OperatorRelease::EARLIER as u64);
    (first..index)
        .zip(leaves.iter().skip(first as usize))
        .map(|(log_index, leaf)| {
            Ok(OperatorEntry {
                log_index,
                leaf: leaf.clone(),
                inclusion_proof: log.inclusion(log_index)?,
                statement: None,
            })
        })
        .collect()
}

/// Keep every statement this broker has made, for whoever asks what it said earlier.
fn remember(
    state: &Path,
    statement: &SignedOperatorStatement,
    digest: [u8; 32],
) -> BrokerResult<Vec<([u8; 32], SignedOperatorStatement)>> {
    let path = state.join("operator-statements.rce");
    let mut made: Vec<([u8; 32], SignedOperatorStatement)> = match std::fs::read(&path) {
        Ok(bytes) => rtk_codec::from_slice(&bytes)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(BrokerError::Config(e.to_string())),
    };
    // The log leaf covers the statement, not its signature. A key
    // rotation can leave the leaf unchanged while replacing the signer.
    if !made
        .iter()
        .any(|(known, signed)| *known == digest && signed == statement)
    {
        made.retain(|(known, _)| *known != digest);
        made.push((digest, statement.clone()));
        let excess = made.len().saturating_sub(OperatorRelease::EARLIER);
        made.drain(..excess);
        crate::witnessing::persist(&path, &rtk_codec::to_vec(&made)?)?;
        rtk_env::log::note!(
            Change,
            rtk_env::log::Step::Broker,
            "stored the current signature on the operator statement",
            from = false,
            to = true
        );
    }
    Ok(made)
}

/// Put this broker's own statements to the entries that hold their digests.
fn claim(entries: &mut [OperatorEntry], own: &[([u8; 32], SignedOperatorStatement)]) {
    for entry in entries {
        entry.statement = own
            .iter()
            .find(|(digest, _)| digest.as_slice() == entry.leaf)
            .map(|(_, statement)| statement.clone());
    }
}
