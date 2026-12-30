//! PRD §§4.2, 4.6, 18.3. PostgreSQL coordinators need no peer connections.
//! Keep only sealed, expiring messages in the lease database. Losing them
//! on a primary change is equivalent to losing the enrolling connection.

use super::{HELD, MAX_BODY, PAGE, RETRY};
use crate::{
    BrokerError, BrokerKeys, BrokerResult,
    wire::{EnrollmentAnswer, EnrollmentPost, EnrollmentRequest, encode},
};
use deadpool_postgres::Pool;
use rtk_crypto::{AeadNonce, OsRng, rand_core::RngCore};
use rtk_proto::BrokerId;
use rtk_types::{OrgId, Outcome};
use std::time::Duration;

fn unavailable<E>(_: E) -> BrokerError {
    BrokerError::refused(Outcome::TargetUnavailable)
}

pub(crate) async fn init(pool: &Pool) -> BrokerResult<()> {
    let client = pool.get().await.map_err(unavailable)?;
    client
        .batch_execute(
            "CREATE UNLOGGED TABLE IF NOT EXISTS broker_enrollment(
            org BYTEA NOT NULL, broker BYTEA NOT NULL, id BIGINT NOT NULL,
            request BYTEA NOT NULL, answer BYTEA,
            offer_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires TIMESTAMPTZ NOT NULL,
            PRIMARY KEY(org, broker, id))",
        )
        .await
        .map_err(unavailable)
}

#[derive(Clone, Copy)]
struct Request {
    org: OrgId,
    broker: BrokerId,
    id: i64,
}

impl Request {
    fn aad(self, answer: bool) -> BrokerResult<Vec<u8>> {
        encode(&(self.org, self.broker, self.id, answer))
    }

    fn seal(self, keys: &BrokerKeys, answer: bool, body: &[u8]) -> BrokerResult<Vec<u8>> {
        let nonce = AeadNonce::random(&mut OsRng);
        let mut sealed = nonce.0.to_vec();
        sealed.extend(keys.relay.seal(&nonce, &self.aad(answer)?, body)?);
        Ok(sealed)
    }

    fn open(self, keys: &BrokerKeys, answer: bool, body: &[u8]) -> BrokerResult<Vec<u8>> {
        let (nonce, ciphertext) = body
            .split_first_chunk::<12>()
            .ok_or_else(|| unavailable(()))?;
        let bytes = keys
            .relay
            .open(&AeadNonce(*nonce), &self.aad(answer)?, ciphertext)?;
        if bytes.len() > MAX_BODY {
            return Err(unavailable(()));
        }
        Ok(bytes.to_vec())
    }
}

pub(crate) async fn post(
    pool: &Pool,
    keys: &BrokerKeys,
    post: EnrollmentPost,
    wait_ms: u64,
) -> BrokerResult<Vec<u8>> {
    let request = Request {
        org: post.org,
        broker: keys.broker_id(),
        id: (OsRng.next_u64() >> 1) as i64,
    };
    let org = post.org.as_bytes().as_slice();
    let broker = request.broker.as_bytes().as_slice();
    let sealed = request.seal(keys, false, &post.body)?;
    {
        let mut client = pool.get().await.map_err(unavailable)?;
        let tx = client.transaction().await.map_err(unavailable)?;
        // Serialize the count and insertion for this org across all nodes.
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended(encode($1, 'hex'), 0))",
            &[&org],
        )
        .await
        .map_err(unavailable)?;
        tx.execute("DELETE FROM broker_enrollment WHERE expires <= now()", &[])
            .await
            .map_err(unavailable)?;
        let count = tx
            .execute(
                "INSERT INTO broker_enrollment(org,broker,id,request,expires)
             SELECT $1,$2,$3,$4,now() + $5::bigint * interval '1 millisecond'
             WHERE (SELECT count(*) FROM broker_enrollment WHERE org = $1) < $6",
                &[
                    &org,
                    &broker,
                    &request.id,
                    &sealed,
                    &i64::try_from(wait_ms).map_err(unavailable)?,
                    &(HELD as i64),
                ],
            )
            .await
            .map_err(unavailable)?;
        if count == 0 {
            return Err(BrokerError::Overloaded {
                retry_after: rtk_types::DurationMs::from_secs(5),
            });
        }
        tx.commit().await.map_err(unavailable)?;
    }
    loop {
        // A waiting HTTP connection never occupies a lease pool connection.
        tokio::time::sleep(Duration::from_millis(250)).await;
        let client = pool.get().await.map_err(unavailable)?;
        if let Some(row) = client
            .query_opt(
                "DELETE FROM broker_enrollment WHERE org=$1 AND broker=$2 AND id=$3
             AND expires > now() AND answer IS NOT NULL RETURNING answer",
                &[&org, &broker, &request.id],
            )
            .await
            .map_err(unavailable)?
        {
            return request.open(keys, true, row.try_get(0).map_err(unavailable)?);
        }
    }
}

pub(crate) async fn exchange(
    pool: &Pool,
    keys: &BrokerKeys,
    org: OrgId,
    answers: Vec<EnrollmentAnswer>,
) -> BrokerResult<Vec<EnrollmentRequest>> {
    if answers.len() > PAGE || answers.iter().any(|a| a.body.len() > MAX_BODY) {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    let client = pool.get().await.map_err(unavailable)?;
    for answer in answers {
        let request = Request {
            org,
            broker: answer.broker,
            id: i64::try_from(answer.id).map_err(|_| BrokerError::refused(Outcome::Malformed))?,
        };
        let sealed = request.seal(keys, true, &answer.body)?;
        client
            .execute(
                "UPDATE broker_enrollment SET answer=$4 WHERE org=$1 AND broker=$2 AND id=$3
             AND expires > now() AND answer IS NULL",
                &[
                    &org.as_bytes().as_slice(),
                    &answer.broker.as_bytes().as_slice(),
                    &request.id,
                    &sealed,
                ],
            )
            .await
            .map_err(unavailable)?;
    }
    let rows = client
        .query(
            "WITH page AS (
            SELECT org,broker,id FROM broker_enrollment
            WHERE org=$1 AND offer_at <= now() AND expires > now() AND answer IS NULL
            ORDER BY offer_at LIMIT $2 FOR UPDATE SKIP LOCKED
         )
         UPDATE broker_enrollment e SET offer_at=now() + $3::bigint * interval '1 second'
         FROM page WHERE (e.org,e.broker,e.id)=(page.org,page.broker,page.id)
         RETURNING e.broker,e.id,e.request",
            &[
                &org.as_bytes().as_slice(),
                &(PAGE as i64),
                &(RETRY.as_secs() as i64),
            ],
        )
        .await
        .map_err(unavailable)?;
    rows.iter()
        .map(|row| {
            let broker: &[u8] = row.try_get(0).map_err(unavailable)?;
            let request = Request {
                org,
                broker: BrokerId::from_bytes(broker.try_into().map_err(unavailable)?),
                id: row.try_get(1).map_err(unavailable)?,
            };
            Ok(EnrollmentRequest {
                broker: request.broker,
                id: u64::try_from(request.id).map_err(unavailable)?,
                body: request.open(keys, false, row.try_get(2).map_err(unavailable)?)?,
            })
        })
        .collect()
}
