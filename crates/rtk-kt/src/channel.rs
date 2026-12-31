//! Installer-pinned release acceptance and rollback persistence (PRD §7.8; spec 05 §7.8).
use crate::{
    CheckpointNote, KtError, ReleaseArtifact, ReleaseEvidence, ReleaseSignerSet, ReleaseUpdate,
    TransparencyPublicKey, TrustChange, WitnessPolicy,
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
impl ReleaseTrust {
    /// Whether an installation can pin this at all.
    pub fn validate(&self) -> Result<(), KtError> {
        self.signers.validate()?;
        self.witnesses.validate()?;
        crate::validate_staleness_bound(self.max_staleness)?;
        crate::LogHead::empty(&self.origin).map(|_| ())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Accepted {
    artifact: ReleaseArtifact,
    checkpoint: CheckpointNote,
}

/// The file belongs to the native installer, outside broker state and broker backups.
pub struct ReleaseChannel {
    connection: Connection,
    /// The trust in force: the installer's, or the one that accepted changes led to.
    trust: ReleaseTrust,
}

/// One value of the stored state.
fn stored<T: serde::de::DeserializeOwned + Serialize>(
    connection: &Connection,
    key: &str,
) -> Result<Option<T>, KtError> {
    let bytes: Option<Vec<u8>> = connection
        .query_row("SELECT value FROM release_state WHERE key=?1", [key], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(bytes.as_deref().map(rtk_codec::from_slice).transpose()?)
}
fn store<T: Serialize>(connection: &Connection, key: &str, value: &T) -> Result<(), KtError> {
    connection.execute(
        "INSERT INTO release_state(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        rusqlite::params![key, rtk_codec::to_vec(value)?],
    )?;
    Ok(())
}
/// The digests of the trusts that changes replaced here, oldest first.
/// The digests of the files the updater put in place.
const WRITTEN: &str = "written";
const REPLACED: &str = "replaced-trusts";
fn trust_digest(trust: &ReleaseTrust) -> Result<[u8; 32], KtError> {
    Ok(rtk_crypto::sha256(&rtk_codec::to_vec(trust)?))
}

/// Public installer state. Read only from the administrator's managed configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReleaseHistory {
    current: ReleaseTrust,
    replaced: Vec<[u8; 32]>,
    /// The signers in force, once a rotation replaced those `current` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rotated: Option<ReleaseSignerSet>,
}

/// A local installer's source of accepted trust changes, independent of the broker.
#[derive(Clone)]
pub enum MonitorChannel {
    Database(std::path::PathBuf),
    System(std::sync::Arc<ReleaseHistory>),
}

impl MonitorChannel {
    /// A separate release line is irrelevant. Read both active and replaced trusts in
    /// one snapshot so a concurrent update cannot make a successor look like a predecessor.
    pub fn resolve(
        &self,
        pin: &ReleaseTrust,
        previous: Option<&ReleaseTrust>,
    ) -> Result<ReleaseTrust, KtError> {
        let unchanged = || {
            if previous.is_some_and(|old| old != pin) {
                Err(KtError::ReleaseSignatureInvalid)
            } else {
                Ok(pin.clone())
            }
        };
        let Some(history) = self.snapshot()? else {
            return unchanged();
        };
        if !history.has_trusted(pin)? {
            return unchanged();
        }
        if let Some(old) = previous
            && !history.has_trusted(old)?
        {
            return Err(KtError::ReleaseSignatureInvalid);
        }
        Ok(history.current.clone())
    }

    /// The release signers in force for this installation, if a release channel installed it.
    pub fn signers(&self) -> Result<Option<ReleaseSignerSet>, KtError> {
        Ok(self.snapshot()?.map(|history| {
            let history = history.into_owned();
            history.rotated.unwrap_or(history.current.signers)
        }))
    }

    fn snapshot(&self) -> Result<Option<std::borrow::Cow<'_, ReleaseHistory>>, KtError> {
        use std::borrow::Cow;
        let path = match self {
            Self::System(history) => return Ok(Some(Cow::Borrowed(history.as_ref()))),
            Self::Database(path) => path,
        };
        if !path
            .try_exists()
            .map_err(|_| KtError::ReleaseSignatureInvalid)?
        {
            return Ok(None);
        }
        let connection =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        connection.execute_batch("BEGIN")?;
        let Some(trust) = stored(&connection, "trust")? else {
            return Ok(None);
        };
        let history = ReleaseChannel { connection, trust }.history()?;
        Ok(Some(Cow::Owned(history)))
    }
}

impl ReleaseHistory {
    fn has_trusted(&self, trust: &ReleaseTrust) -> Result<bool, KtError> {
        Ok(*trust == self.current || self.replaced.contains(&trust_digest(trust)?))
    }
}

impl ReleaseChannel {
    /// Open the state at `path`, and pin `trust` if nothing is pinned yet. Otherwise `trust` has to
    /// be the one in force, or one that was in force here before a change replaced it: the
    /// installer's file still names that one.
    pub fn open(path: impl AsRef<std::path::Path>, trust: ReleaseTrust) -> Result<Self, KtError> {
        trust.validate()?;
        let mut connection = Connection::open(path)?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS release_state (key TEXT PRIMARY KEY, value BLOB NOT NULL);")?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pinned = stored(&tx, "trust")?;
        if pinned.is_none() {
            store(&tx, "trust", &trust)?;
        }
        tx.commit()?;
        let channel = Self {
            connection,
            trust: pinned.unwrap_or_else(|| trust.clone()),
        };
        if !channel.has_trusted(&trust)? {
            return Err(KtError::ReleaseSignatureInvalid);
        }
        Ok(channel)
    }

    /// Open the state at `path` under the trust it holds, if it holds one. A newer installer's
    /// file may name a trust that only the changes in the next release lead to.
    pub fn reopen(path: impl AsRef<std::path::Path>) -> Result<Option<Self>, KtError> {
        let path = path.as_ref();
        if !path.is_file() {
            return Ok(None);
        }
        let connection = Connection::open(path)?;
        connection.execute_batch("PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS release_state (key TEXT PRIMARY KEY, value BLOB NOT NULL);")?;
        Ok(stored(&connection, "trust")?.map(|trust| Self { connection, trust }))
    }

    /// Public part of the installed state for services without access to the installer database.
    pub fn history(&self) -> Result<ReleaseHistory, KtError> {
        Ok(ReleaseHistory {
            current: self.trust.clone(),
            replaced: stored(&self.connection, REPLACED)?.unwrap_or_default(),
            rotated: Some(self.signers()?).filter(|signers| *signers != self.trust.signers),
        })
    }

    /// The trust in force.
    pub fn trust(&self) -> &ReleaseTrust {
        &self.trust
    }

    /// Whether `trust` is in force here, or was before a change replaced it.
    pub fn has_trusted(&self, trust: &ReleaseTrust) -> Result<bool, KtError> {
        self.history()?.has_trusted(trust)
    }

    /// Put the next trust in the place of the one in force, and return whether that happened. A
    /// change that starts from another trust is passed over: a release carries every change there
    /// ever was, for installations of any age. Which release is installed, and which versions were
    /// withdrawn, stays known, so a new log cannot bring an old release back. No change leads back
    /// to a trust that was given up.
    pub fn change_trust(&mut self, change: &TrustChange, now: Timestamp) -> Result<bool, KtError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if stored::<ReleaseTrust>(&tx, "trust")?.as_ref() != Some(&change.previous) {
            return Ok(false);
        }
        let signers = stored(&tx, "signers")?.unwrap_or_else(|| change.previous.signers.clone());
        change.verify(&signers, now)?;
        let mut replaced: Vec<[u8; 32]> = stored(&tx, REPLACED)?.unwrap_or_default();
        if replaced.contains(&trust_digest(&change.next)?) {
            return Err(KtError::ReleaseRollbackRefused);
        }
        replaced.push(trust_digest(&change.previous)?);
        store(&tx, REPLACED, &replaced)?;
        store(&tx, "trust", &change.next)?;
        tx.commit()?;
        self.trust = change.next.clone();
        Ok(true)
    }

    /// The size of the release log at the head accepted last, from which the next one must be
    /// shown to have grown. A log that a change of trust brought has no such head at first.
    pub fn log_size(&self) -> Result<Option<u64>, KtError> {
        Ok(stored::<Accepted>(&self.connection, "accepted")?
            .filter(|accepted| accepted.checkpoint.head().origin == self.trust.origin)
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

    /// Whether an update may replace a file with these contents: it wrote them, or the installer
    /// did. A file somebody else put there stays (§7.8).
    pub fn wrote(&self, digest: &[u8; 32]) -> Result<bool, KtError> {
        let written: Vec<[u8; 32]> = stored(&self.connection, WRITTEN)?.unwrap_or_default();
        Ok(written.contains(digest)
            || self.accepted()?.is_some_and(|a| a.digest == *digest)
            || self
                .installed_artifact()?
                .is_some_and(|a| a.digest == *digest))
    }

    /// Remember the contents of a file before it is put in place. An interrupted update leaves
    /// either the file before it or this one, and both are known.
    pub fn record_written(&mut self, digest: [u8; 32]) -> Result<(), KtError> {
        const KEPT: usize = 16;
        let mut written: Vec<[u8; 32]> = stored(&self.connection, WRITTEN)?.unwrap_or_default();
        written.retain(|known| *known != digest);
        written.push(digest);
        written.drain(..written.len().saturating_sub(KEPT));
        store(&self.connection, WRITTEN, &written)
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
            // After a change to another log, the old one's head says nothing about it.
            old.as_ref()
                .map(|old| &old.checkpoint)
                .filter(|checkpoint| checkpoint.head().origin == self.trust.origin),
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
