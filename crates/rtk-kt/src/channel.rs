//! Installer-pinned release acceptance and rollback persistence (PRD §7.8; spec 05 §7.8).
use crate::{
    CheckpointNote, KtError, ReleaseArtifact, ReleaseEvidence, ReleaseSignerSet, ReleaseUpdate,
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

    /// The size of the release log at the head accepted last, from which the next one must be
    /// shown to have grown.
    pub fn log_size(&self) -> Result<Option<u64>, KtError> {
        let bytes: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT value FROM release_state WHERE key='accepted'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(bytes
            .as_deref()
            .map(rtk_codec::from_slice::<Accepted>)
            .transpose()?
            .map(|accepted| accepted.checkpoint.head().size))
    }

    /// The signers in force: the installer's, or those an accepted rotation put in their place.
    pub fn signers(&self) -> Result<ReleaseSignerSet, KtError> {
        let bytes: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT value FROM release_state WHERE key='signers'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(bytes
            .as_deref()
            .map(rtk_codec::from_slice)
            .transpose()?
            .unwrap_or_else(|| self.trust.signers.clone()))
    }

    pub fn accepted(&self) -> Result<Option<ReleaseArtifact>, KtError> {
        Self::read_accepted(&self.connection)
    }

    /// The artifact last accepted by the channel stored at `path`, for a reader that only
    /// checks what is installed and needs no trust to do it.
    pub fn accepted_at(
        path: impl AsRef<std::path::Path>,
    ) -> Result<Option<ReleaseArtifact>, KtError> {
        let connection = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.execute_batch("PRAGMA busy_timeout=5000;")?;
        Self::read_accepted(&connection)
    }

    fn read_accepted(connection: &Connection) -> Result<Option<ReleaseArtifact>, KtError> {
        let bytes: Option<Vec<u8>> = connection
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

    /// The version authority is a verified update or the signed installer's pinned artifact.
    /// A fresh updater database must not treat an existing installation as version zero.
    pub fn installed_artifact(&self) -> Result<Option<ReleaseArtifact>, KtError> {
        if let Some(accepted) = self.accepted()? {
            return Ok(Some(accepted));
        }
        let bytes: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT value FROM release_state WHERE key='installer'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        bytes
            .as_deref()
            .map(rtk_codec::from_slice)
            .transpose()
            .map_err(Into::into)
    }

    /// The native driver checks an existing destination against this installer-provisioned
    /// public descriptor. Once recorded, the installer pin cannot be replaced.
    pub fn pin_installer_artifact(&mut self, artifact: &ReleaseArtifact) -> Result<(), KtError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let bytes: Option<Vec<u8>> = tx
            .query_row(
                "SELECT value FROM release_state WHERE key='installer'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if bytes
            .as_deref()
            .map(rtk_codec::from_slice::<ReleaseArtifact>)
            .transpose()?
            .as_ref()
            .is_some_and(|old| old != artifact)
        {
            return Err(KtError::ReleaseSignatureInvalid);
        }
        let accepted: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM release_state WHERE key='accepted')",
            [],
            |r| r.get(0),
        )?;
        if accepted {
            return Err(KtError::ReleaseRollbackRefused);
        }
        tx.execute(
            "INSERT OR IGNORE INTO release_state(key,value) VALUES('installer',?1)",
            [rtk_codec::to_vec(artifact)?],
        )?;
        tx.commit()?;
        Ok(())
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
    ///
    /// The release must be the last entry of its log, which serves one package line. An earlier
    /// entry is as genuine, and its place under today's head can be proven just as well, so a
    /// download server could otherwise offer a release that a later one replaced.
    ///
    /// A downgrade that this installation accepted withdraws every version up to the one it names.
    /// Their signatures still hold, and the log's operator could log one again as the newest, so
    /// all of them stay refused, except the release that is installed. Another downgrade
    /// statement from at least that version is the only way to one of them.
    pub fn accept(
        &mut self,
        update: &ReleaseUpdate,
        artifact: &[u8],
        now: Timestamp,
    ) -> Result<ReleaseEvidence, KtError> {
        if rtk_crypto::sha256(artifact) != update.artifact.digest {
            return Err(KtError::ReleaseSignatureInvalid);
        }
        if update.log_index.checked_add(1) != Some(update.checkpoint.head().size) {
            return Err(KtError::ReleaseRollbackRefused);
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
        let installer: Option<Vec<u8>> = tx
            .query_row(
                "SELECT value FROM release_state WHERE key='installer'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let installer = installer
            .as_deref()
            .map(rtk_codec::from_slice::<ReleaseArtifact>)
            .transpose()?;
        let installed = old.as_ref().map(|old| &old.artifact).or(installer.as_ref());
        if installed.is_some_and(|old| {
            old.version == update.artifact.version && old.digest != update.artifact.digest
        }) {
            return Err(KtError::ReleaseRollbackRefused);
        }
        let withdrawn: Option<Vec<u8>> = tx
            .query_row(
                "SELECT value FROM release_state WHERE key='withdrawn'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let withdrawn = withdrawn
            .as_deref()
            .map(rtk_codec::from_slice::<u64>)
            .transpose()?
            .unwrap_or(0);
        let held = installed == Some(&update.artifact);
        let floor = installed.map_or(0, |artifact| artifact.version);
        let floor = if held { floor } else { floor.max(withdrawn) };
        if !held && withdrawn != 0 && update.artifact.version == withdrawn {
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
            floor,
            &signers,
            &self.trust.witnesses,
            old.as_ref().map(|s| &s.checkpoint),
            now,
            self.trust.max_staleness,
            &self.trust.origin,
            &self.trust.log_key,
        )?;
        let evidence = ReleaseEvidence::of(
            update,
            &signers,
            &self.trust.witnesses,
            &self.trust.origin,
            now,
            self.trust.max_staleness,
        );
        // The statement counts even where this installation never had the withdrawn version.
        if let Some(downgrade) = &update.downgrade {
            if downgrade.to_version != update.artifact.version
                || downgrade.digest != update.artifact.digest
            {
                return Err(KtError::ReleaseRollbackRefused);
            }
            downgrade.verify(&signers, &self.trust.origin)?;
            tx.execute("INSERT INTO release_state(key,value) VALUES('withdrawn',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [rtk_codec::to_vec(&withdrawn.max(downgrade.from_version))?])?;
        }
        let accepted = rtk_codec::to_vec(&Accepted {
            artifact: update.artifact.clone(),
            checkpoint: update.checkpoint.clone(),
        })?;
        tx.execute("INSERT INTO release_state(key,value) VALUES('accepted',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value", [&accepted])?;
        tx.commit()?;
        Ok(evidence)
    }
}
