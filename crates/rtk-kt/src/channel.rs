//! Installer-pinned release acceptance and rollback persistence (PRD §7.8; spec 05 §7.8).
use crate::{
    CheckpointNote, KtError, ReleaseArtifact, ReleaseSignerSet, ReleaseUpdate,
    TransparencyPublicKey, WitnessPolicy,
};
use rtk_types::{DurationMs, Timestamp};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseTrust {
    pub signers: ReleaseSignerSet,
    pub witnesses: WitnessPolicy,
    pub origin: String,
    pub log_key: TransparencyPublicKey,
    pub max_staleness: DurationMs,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Accepted {
    artifact: ReleaseArtifact,
    checkpoint: CheckpointNote,
}

/// The file belongs to the native installer, outside broker state and broker backups.
pub struct ReleaseChannel {
    connection: Connection,
    trust: ReleaseTrust,
}

impl ReleaseChannel {
    pub fn open(path: impl AsRef<std::path::Path>, trust: ReleaseTrust) -> Result<Self, KtError> {
        trust.signers.validate()?;
        trust.witnesses.validate()?;
        crate::validate_staleness_bound(trust.max_staleness)?;
        crate::LogHead::empty(&trust.origin)?;
        let mut connection = Connection::open(path)?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS release_state (key TEXT PRIMARY KEY, value BLOB NOT NULL);")?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let encoded = rtk_codec::to_vec(&trust)?;
        let old: Option<Vec<u8>> = tx
            .query_row(
                "SELECT value FROM release_state WHERE key='trust'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if old.as_ref().is_some_and(|old| *old != encoded) {
            return Err(KtError::ReleaseSignatureInvalid);
        }
        tx.execute(
            "INSERT OR IGNORE INTO release_state(key,value) VALUES('trust',?1)",
            [&encoded],
        )?;
        tx.commit()?;
        Ok(Self { connection, trust })
    }

    pub fn accepted(&self) -> Result<Option<ReleaseArtifact>, KtError> {
        let bytes: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT value FROM release_state WHERE key='accepted'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        bytes
            .map(|bytes| {
                rtk_codec::from_slice::<Accepted>(&bytes)
                    .map(|s| s.artifact)
                    .map_err(Into::into)
            })
            .transpose()
    }

    pub fn rotate(
        &mut self,
        next: &ReleaseSignerSet,
        signatures: &[crate::ReleaseSignature],
    ) -> Result<(), KtError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let bytes: Option<Vec<u8>> = tx
            .query_row(
                "SELECT value FROM release_state WHERE key='signers'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let current = bytes
            .as_deref()
            .map(rtk_codec::from_slice::<ReleaseSignerSet>)
            .transpose()?
            .unwrap_or_else(|| self.trust.signers.clone());
        let history_key = format!("rotation:{}", next.generation);
        if next.generation <= current.generation {
            let previous: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT value FROM release_state WHERE key=?1",
                    [&history_key],
                    |r| r.get(0),
                )
                .optional()?;
            return if previous == Some(rtk_codec::to_vec(next)?) {
                Ok(())
            } else {
                Err(KtError::ReleaseSignatureInvalid)
            };
        }
        current.accept_rotation(next, signatures)?;
        tx.execute(
            "INSERT INTO release_state(key,value) VALUES(?1,?2)",
            rusqlite::params![history_key, rtk_codec::to_vec(next)?],
        )?;
        tx.execute("INSERT INTO release_state(key,value) VALUES('signers',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [rtk_codec::to_vec(next)?])?;
        tx.commit()?;
        Ok(())
    }

    /// Verify the exact delivered bytes, threshold, inclusion, independent witnesses and log
    /// consistency before changing acceptance state. Replays never extend head freshness.
    pub fn accept(
        &mut self,
        update: &ReleaseUpdate,
        artifact: &[u8],
        now: Timestamp,
    ) -> Result<(), KtError> {
        if rtk_crypto::sha256(artifact) != update.artifact.digest {
            return Err(KtError::ReleaseSignatureInvalid);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let bytes: Option<Vec<u8>> = tx
            .query_row(
                "SELECT value FROM release_state WHERE key='accepted'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let old = bytes
            .as_deref()
            .map(rtk_codec::from_slice::<Accepted>)
            .transpose()?;
        if old.as_ref().is_some_and(|old| {
            old.artifact.version == update.artifact.version
                && old.artifact.digest != update.artifact.digest
        }) {
            return Err(KtError::ReleaseRollbackRefused);
        }
        let signers: Option<Vec<u8>> = tx
            .query_row(
                "SELECT value FROM release_state WHERE key='signers'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let signers = signers
            .as_deref()
            .map(rtk_codec::from_slice::<ReleaseSignerSet>)
            .transpose()?
            .unwrap_or_else(|| self.trust.signers.clone());
        crate::verify_release_update(
            update,
            old.as_ref().map_or(0, |s| s.artifact.version),
            &signers,
            &self.trust.witnesses,
            old.as_ref().map(|s| &s.checkpoint),
            now,
            self.trust.max_staleness,
            &self.trust.origin,
            &self.trust.log_key,
        )?;
        let accepted = rtk_codec::to_vec(&Accepted {
            artifact: update.artifact.clone(),
            checkpoint: update.checkpoint.clone(),
        })?;
        tx.execute("INSERT INTO release_state(key,value) VALUES('accepted',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [&accepted])?;
        tx.commit()?;
        Ok(())
    }
}
