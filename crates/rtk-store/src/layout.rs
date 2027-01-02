//! Ordered store upgrades (§5.1, §19, §22.8). The caller owns the schema lock and
//! transaction. A step and its marker are never committed separately.
use crate::{StoreError, StoreResult};
use rtk_env::log::Step;
use rtk_env::note;
use std::time::Instant;

/// Version one is the initial schema. Append one statement batch per revision.
/// These indexes serve expiry sweeps and the removal of all pointers on burn.
pub const PRIMARY_STEPS: &[&str] = &[
    "CREATE INDEX IF NOT EXISTS dedup_expiry ON sequenced_dedup(space_id,expires_at) WHERE expires_at IS NOT NULL",
    "CREATE INDEX IF NOT EXISTS queue_by_message ON queue_pointers(space_id,seq)",
];

/// The immutable entries and heads are unchanged. Only the beside table is new.
pub const JOURNAL_STEPS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS journal_beside(scope BYTEA NOT NULL,dedup_key BYTEA NOT NULL,digest BYTEA NOT NULL,body BYTEA NOT NULL,PRIMARY KEY(scope,dedup_key,digest))",
];

/// Each physical database keeps the marker of its own role.
#[derive(Clone, Copy)]
pub enum Schema {
    Primary,
    Journal,
    Endpoint,
}

impl Schema {
    pub fn marker(self) -> &'static str {
        match self {
            Self::Primary => "rtk_primary_layout",
            Self::Journal => "rtk_journal_layout",
            Self::Endpoint => "sdk-record-version",
        }
    }

    /// The marker must have exactly one row and a positive version.
    pub fn invalid_marker(self) -> StoreError {
        note!(
            Refused,
            Step::Storage,
            "invalid store layout marker",
            journal = matches!(self, Self::Journal)
        );
        match self {
            Self::Journal => StoreError::IncompatibleJournal,
            Self::Primary => StoreError::IncompatiblePrimary,
            Self::Endpoint => StoreError::Invalid("invalid endpoint layout marker".into()),
        }
    }

    pub fn validate(self, version: i64, current: i32) -> StoreResult<i32> {
        if version > i64::from(current) {
            note!(
                Refused,
                Step::Storage,
                "newer store layout",
                version,
                current
            );
            return Err(StoreError::Newer(
                match self {
                    Self::Primary => "This primary database",
                    Self::Journal => "This journal",
                    Self::Endpoint => "This endpoint database",
                }
                .into(),
            ));
        }
        if version < 1 {
            return Err(self.invalid_marker());
        }
        Ok(version as i32)
    }

    pub fn start(self, from: i32, to: i32) -> Migration {
        let migration = Migration {
            from,
            to,
            started: Instant::now(),
            finished: from == to,
        };
        if from != to {
            note!(
                Info,
                Step::Storage,
                "starting store migration",
                from,
                to,
                primary = matches!(self, Self::Primary),
                journal = matches!(self, Self::Journal),
                endpoint = matches!(self, Self::Endpoint)
            );
        }
        migration
    }
}

/// Bounds the diagnostics to the migration, including the commit.
pub struct Migration {
    from: i32,
    to: i32,
    started: Instant,
    finished: bool,
}

impl Migration {
    pub fn steps(&self) -> impl Iterator<Item = i32> {
        self.from + 1..=self.to
    }

    pub fn step(&self, to: i32) {
        note!(
            Change,
            Step::Storage,
            "staged store layout",
            from = to - 1,
            to = to,
            elapsed = self.started.elapsed()
        );
    }

    /// Call only after commit. A lost commit response must not be reported as rollback.
    pub fn committed(mut self) {
        if !self.finished {
            note!(
                Change,
                Step::Storage,
                "committed store layout",
                from = self.from,
                to = self.to,
                elapsed = self.started.elapsed()
            );
            self.finished = true;
        }
    }
}

impl Drop for Migration {
    fn drop(&mut self) {
        if !self.finished {
            note!(
                Error,
                Step::Storage,
                "migration did not confirm commit, reopen to check the durable layout",
                from = self.from,
                to = self.to,
                elapsed = self.started.elapsed()
            );
        }
    }
}

pub(crate) fn sqlite_version(
    db: &rusqlite::Connection,
    schema: Schema,
    current: i32,
) -> StoreResult<Option<i32>> {
    use crate::sqlite::error;
    let table = schema.marker();
    if !db.table_exists(None, table).map_err(error)? {
        if matches!(schema, Schema::Primary) && db.table_exists(None, "space_log").map_err(error)? {
            return Err(StoreError::IncompatiblePrimary);
        }
        return Ok(None);
    }
    let version: Option<i64> = db
        .query_row(
            &format!("SELECT CASE WHEN count(*)=1 THEN min(version) END FROM {table}"),
            [],
            |row| row.get(0),
        )
        .map_err(error)?;
    schema
        .validate(version.ok_or_else(|| schema.invalid_marker())?, current)
        .map(Some)
}

pub(crate) fn sqlite_steps(
    db: &rusqlite::Connection,
    schema: Schema,
    version: Option<i32>,
    steps: &[&str],
) -> StoreResult<Migration> {
    use crate::sqlite::error;
    let table = schema.marker();
    if version.is_none() {
        db.execute_batch(&format!(
            "CREATE TABLE {table}(version INTEGER NOT NULL); INSERT INTO {table} VALUES (1);"
        ))
        .map_err(error)?;
    }
    let migration = schema.start(version.unwrap_or(1), 1 + steps.len() as i32);
    for to in migration.steps() {
        db.execute_batch(steps[(to - 2) as usize]).map_err(error)?;
        if db
            .execute(
                &format!("UPDATE {table} SET version=?1 WHERE version=?2"),
                [to, to - 1],
            )
            .map_err(error)?
            != 1
        {
            return Err(schema.invalid_marker());
        }
        migration.step(to);
    }
    Ok(migration)
}
