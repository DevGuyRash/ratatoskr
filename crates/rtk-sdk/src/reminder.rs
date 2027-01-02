//! Endpoint-local timers and missed firings (PRD §6.10, spec 04 rule 55).
use crate::{
    Endpoint, Result,
    store::{self, Tx, kind::REMINDER},
};
use rtk_env::log::{Step, note};
use rtk_types::{DurationMs, HasOutcome, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

const LATE: DurationMs = DurationMs::from_secs(60);
const HISTORY: DurationMs = DurationMs::from_days(7);
const MAX_PENDING: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReminderId(pub [u8; 16]);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reminder {
    pub id: ReminderId,
    pub at: Timestamp,
    pub note: String,
    pub fired_at: Option<Timestamp>,
    pub late: bool,
}

// Pending and previously fired records retain their existing RCE encoding. A firing
// additionally records whether it was missed, even after another restart.
#[derive(Serialize, Deserialize)]
struct Record {
    at: Timestamp,
    note: String,
    fired_at: Option<Timestamp>,
}

fn records(tx: &Tx<'_>) -> Result<Vec<Reminder>> {
    let mut query = tx
        .raw()
        .prepare("SELECT key, value FROM sdk_records WHERE kind = ?1 ORDER BY key")?;
    let mut rows = query.query([REMINDER])?;
    let mut records = Vec::new();
    while let Some(row) = rows.next()? {
        let decoded = (|| -> Result<Reminder> {
            let key = row.get::<_, Vec<u8>>(0)?;
            let id = ReminderId(store::exact(&key, "reminder key")?);
            let bytes = row.get::<_, Vec<u8>>(1)?;
            let (record, late) = match store::decode::<Record>(&bytes) {
                Ok(record) => {
                    let late = record
                        .fired_at
                        .is_some_and(|at| at.saturating_since(record.at) > LATE);
                    (record, late)
                }
                Err(_) => store::stored::<(Record, bool)>(REMINDER, &bytes)?,
            };
            Ok(Reminder {
                id,
                at: record.at,
                note: record.note,
                fired_at: record.fired_at,
                late,
            })
        })();
        match decoded {
            Ok(record) => records.push(record),
            Err(error) => note!(
                Error,
                Step::Reminders,
                "unreadable local reminder passed over",
                outcome = error.outcome()
            ),
        }
    }
    Ok(records)
}

impl Endpoint {
    /// Schedule a note on this device alone.
    pub async fn set_reminder(&self, at: Timestamp, note: String) -> Result<ReminderId> {
        if note.len() > 4096 {
            return Err(Outcome::Malformed.into());
        }
        self.run_changed(move |ctx| {
            if records(ctx.tx)?
                .iter()
                .filter(|r| r.fired_at.is_none())
                .count()
                >= MAX_PENDING
            {
                return Err(Outcome::Overloaded.into());
            }
            let id = ReminderId(ctx.random());
            ctx.tx.put(
                REMINDER,
                &id.0,
                &Record {
                    at,
                    note,
                    fired_at: None,
                },
            )?;
            Ok(id)
        })
        .await
    }

    /// List outstanding reminders and recent firings in due order.
    pub async fn reminders(&self) -> Result<Vec<Reminder>> {
        self.run(|ctx| {
            let mut reminders = records(ctx.tx)?;
            reminders.sort_by_key(|r| (r.at, r.id));
            Ok(reminders)
        })
        .await
    }

    /// Fire each due reminder once. The broker and other endpoints take no part.
    pub async fn due_reminders(&self) -> Result<Vec<Reminder>> {
        Ok(self.poll_reminders().await?.0)
    }

    /// Commit firings and calculate the next local timer in the same transaction.
    pub async fn poll_reminders(&self) -> Result<(Vec<Reminder>, Option<Timestamp>)> {
        let (due, next) = self
            .run(|ctx| {
                let mut due = Vec::new();
                let mut next = None::<Timestamp>;
                for mut reminder in records(ctx.tx)? {
                    let key = &reminder.id.0;
                    if let Some(fired) = reminder.fired_at {
                        if ctx.now.saturating_since(fired) >= HISTORY
                            && let Err(error) = ctx.tx.delete(REMINDER, key)
                        {
                            if ctx.tx.raw().is_autocommit() {
                                return Err(error);
                            }
                            note!(
                                Error,
                                Step::Reminders,
                                "reminder cleanup deferred",
                                outcome = error.outcome()
                            );
                        }
                        continue;
                    }
                    if reminder.at > ctx.now {
                        next = Some(next.map_or(reminder.at, |t| t.min(reminder.at)));
                        continue;
                    }
                    reminder.late = reminder.at < ctx.inner.opened_at
                        || ctx.now.saturating_since(reminder.at) > LATE;
                    reminder.fired_at = Some(ctx.now);
                    let fired = Record {
                        at: reminder.at,
                        note: reminder.note.clone(),
                        fired_at: reminder.fired_at,
                    };
                    match ctx.tx.put(REMINDER, key, &(fired, reminder.late)) {
                        Ok(()) => due.push(reminder),
                        Err(error) if !ctx.tx.raw().is_autocommit() => {
                            note!(
                                Error,
                                Step::Reminders,
                                "a due reminder could not be recorded as fired; tried again",
                                due = reminder.at,
                                retry = DurationMs::from_secs(5),
                                outcome = error.outcome()
                            );
                            let retry = ctx.now.saturating_add(DurationMs::from_secs(5));
                            next = Some(next.map_or(retry, |t| t.min(retry)));
                        }
                        Err(error) => return Err(error),
                    }
                }
                Ok((due, next))
            })
            .await?;
        if !due.is_empty() {
            self.notify();
        }
        Ok((due, next))
    }
}
