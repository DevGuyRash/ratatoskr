//! A pooled connection that goes back to the pool only while no statement runs on it.

use deadpool_postgres::{Client, Pool, PoolError};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use tokio_postgres::types::ToSql;
use tokio_postgres::{Error, Row, SimpleQueryMessage, Statement, ToStatement};

type Params<'a> = &'a [&'a (dyn ToSql + Sync)];

/// Dropping a query stops the wait and not the statement, and PostgreSQL answers one connection's
/// statements in turn. The next borrower would wait for the abandoned one, so such a connection is
/// closed. Every statement goes through the methods here, which is why nothing hands out the client.
pub(crate) struct Pooled {
    client: Option<Client>,
    running: AtomicUsize,
}

impl Pooled {
    pub(crate) async fn get(pool: &Pool) -> Result<Self, PoolError> {
        Ok(Self {
            client: Some(pool.get().await?),
            running: AtomicUsize::new(0),
        })
    }

    /// Close the connection instead of returning it.
    pub(crate) fn discard(mut self) {
        self.close();
    }

    fn close(&mut self) {
        if let Some(client) = self.client.take() {
            drop(Client::take(client));
        }
    }

    fn client(&self) -> &Client {
        self.client.as_ref().expect("held until dropped")
    }

    /// Count `statement` until it has answered. One that is dropped first stays counted.
    async fn run<T>(&self, statement: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
        self.running.fetch_add(1, Relaxed);
        let result = statement.await;
        self.running.fetch_sub(1, Relaxed);
        result
    }

    pub(crate) async fn query<S>(&self, sql: &S, params: Params<'_>) -> Result<Vec<Row>, Error>
    where
        S: ?Sized + ToStatement + Sync,
    {
        self.run(self.client().query(sql, params)).await
    }

    pub(crate) async fn query_one<S>(&self, sql: &S, params: Params<'_>) -> Result<Row, Error>
    where
        S: ?Sized + ToStatement + Sync,
    {
        self.run(self.client().query_one(sql, params)).await
    }

    pub(crate) async fn query_opt<S>(
        &self,
        sql: &S,
        params: Params<'_>,
    ) -> Result<Option<Row>, Error>
    where
        S: ?Sized + ToStatement + Sync,
    {
        self.run(self.client().query_opt(sql, params)).await
    }

    pub(crate) async fn execute<S>(&self, sql: &S, params: Params<'_>) -> Result<u64, Error>
    where
        S: ?Sized + ToStatement + Sync,
    {
        self.run(self.client().execute(sql, params)).await
    }

    pub(crate) async fn batch_execute(&self, sql: &str) -> Result<(), Error> {
        self.run(self.client().batch_execute(sql)).await
    }

    pub(crate) async fn simple_query(&self, sql: &str) -> Result<Vec<SimpleQueryMessage>, Error> {
        self.run(self.client().simple_query(sql)).await
    }

    pub(crate) async fn prepare_cached(&self, sql: &str) -> Result<Statement, Error> {
        self.run(self.client().prepare_cached(sql)).await
    }
}

impl Drop for Pooled {
    fn drop(&mut self) {
        if *self.running.get_mut() > 0 {
            self.close();
        }
    }
}
