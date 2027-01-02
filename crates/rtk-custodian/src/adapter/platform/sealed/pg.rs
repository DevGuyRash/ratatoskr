//! Matrix device state on PostgreSQL (§7.11, §25 E3). The rows are sealed as on SQLite, and stand in
//! tables that no custody backup reads. Every write holds the custodian's head row against a
//! takeover, so a custodian that was fenced off moves no ratchet and a device is never used twice.
use crate::error::{Error, Result};
use crate::store_pg::{Session, bounded, pg, signed};
use deadpool_postgres::Pool;
use rtk_types::Outcome;

/// One row to write, or to delete where it has no value.
pub(super) type Row = (&'static str, String, Option<Vec<u8>>);

/// Keep the same head locked through every device mutation.
async fn guard(session: &Session, fencing: i64) -> Result<()> {
        let held = session.client()?
            .query_opt(
                "SELECT fencing FROM custodian_head WHERE id = 1 FOR SHARE",
                &[],
            )
            .await
            .map_err(pg("read custodian head"))?;
        if held.is_none_or(|row| row.get::<_, i64>(0) != fencing) {
            return Err(Error::new(Outcome::Fenced, "anchored head superseded"));
        }
    Ok(())
}

/// See `DeviceStore::bind`.
pub(super) async fn bind(
    pool: &Pool,
    handle: &str,
    device: &str,
    generation: u64,
    end: bool,
    fencing: u64,
) -> Result<bool> {
    let generation = signed(generation)?;
    bounded(async {
        let session = Session::begin(pool, "READ COMMITTED").await?;
        guard(&session, signed(fencing)?).await?;
        let client = session.client()?;
        client
            .execute(
                "INSERT INTO custodian_matrix_owners (handle, device, generation, ended)
                 VALUES ($1, $2, $3, FALSE) ON CONFLICT (handle) DO NOTHING",
                &[&handle, &device, &generation],
            )
            .await
            .map_err(pg("own a Matrix device"))?;
        let owned = client
            .execute(
                "UPDATE custodian_matrix_owners SET ended = $4, generation = $3
                 WHERE handle = $1 AND device = $2 AND generation <= $3 AND (NOT ended OR $4)",
                &[&handle, &device, &generation, &end],
            )
            .await
            .map_err(pg("own a Matrix device"))?;
        session.commit().await?;
        Ok(owned == 1)
    })
    .await
}

pub(super) async fn owner(pool: &Pool, handle: &str, through: u64) -> Result<Option<String>> {
    let through = signed(through)?;
    bounded(async {
        let session = Session::begin(pool, "READ COMMITTED").await?;
        let row = session
            .client()?
            .query_opt(
                "SELECT device FROM custodian_matrix_owners WHERE handle = $1 AND generation <= $2",
                &[&handle, &through],
            )
            .await
            .map_err(pg("find a Matrix device"))?;
        session.commit().await?;
        Ok(row.map(|row| row.get(0)))
    })
    .await
}

pub(super) async fn erase(pool: &Pool, device: &str, fencing: u64) -> Result<()> {
    bounded(async {
        let session = Session::begin(pool, "READ COMMITTED").await?;
        guard(&session, signed(fencing)?).await?;
        session
            .client()?
            .execute(
                "DELETE FROM custodian_matrix_devices WHERE device = $1",
                &[&device],
            )
            .await
            .map_err(pg("erase a Matrix device"))?;
        session.commit().await
    })
    .await
}

pub(super) async fn read(pool: &Pool, device: &str) -> Result<Vec<(String, String, Vec<u8>)>> {
    bounded(async {
        let session = Session::begin(pool, "READ COMMITTED").await?;
        let rows = session
            .client()?
            .query(
                "SELECT kind, slot, sealed FROM custodian_matrix_devices WHERE device = $1
                 ORDER BY kind COLLATE \"C\", slot COLLATE \"C\"",
                &[&device],
            )
            .await
            .map_err(pg("read a Matrix device"))?;
        session.commit().await?;
        Ok(rows
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect())
    })
    .await
}

pub(super) async fn write(pool: &Pool, device: &str, fencing: u64, rows: &[Row]) -> Result<()> {
    let fencing = signed(fencing)?;
    bounded(async {
        let session = Session::begin(pool, "READ COMMITTED").await?;
        let client = session.client()?;
        guard(&session, fencing).await?;
        // The lock keeps the attachment from ending before these rows are there to be erased.
        let ended = client
            .query_opt(
                "SELECT ended FROM custodian_matrix_owners WHERE device = $1 FOR SHARE",
                &[&device],
            )
            .await
            .map_err(pg("find a Matrix device"))?;
        if ended.is_some_and(|row| row.get(0)) {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "the Matrix attachment ended",
            ));
        }
        for (kind, slot, sealed) in rows {
            match sealed {
                Some(sealed) => client
                    .execute(
                        "INSERT INTO custodian_matrix_devices (device, kind, slot, sealed)
                         VALUES ($1, $2, $3, $4)
                         ON CONFLICT (device, kind, slot) DO UPDATE SET sealed = excluded.sealed",
                        &[&device, kind, slot, sealed],
                    )
                    .await
                    .map_err(pg("write a Matrix device"))?,
                None => client
                    .execute(
                        "DELETE FROM custodian_matrix_devices
                         WHERE device = $1 AND kind = $2 AND slot = $3",
                        &[&device, kind, slot],
                    )
                    .await
                    .map_err(pg("write a Matrix device"))?,
            };
        }
        session.commit().await
    })
    .await
}
