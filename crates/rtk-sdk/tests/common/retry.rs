//! Retry policy fixtures for PRD §10.1 handling, quarantine and bounded transmission tests.
use super::common::{Member, WAIT};

/// Seed a persisted retry policy for bounded recovery tests (PRD §10.1).
pub fn set_retry_policy(member: &Member, retry: rtk_delivery::RetryPolicy) {
    let db = rusqlite::Connection::open(&member.db).unwrap();
    db.busy_timeout(WAIT).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO sdk_records(kind,key,value) VALUES('singleton',?1,?2)",
        rusqlite::params![b"handling-retry-policy", rtk_codec::to_vec(&retry).unwrap()],
    )
    .unwrap();
}
