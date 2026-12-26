//! Bounded worker pools (§15.1, architecture §2.10): webhook dispatch, bridge posting, notify
//! delivery and link serving each run in a pool of their own, so a slow or failing sink,
//! platform or link store exhausts only its own pool and never competes with sequencing.
//!
//! A pool runs at most `workers` jobs at once with at most `queue` more waiting, and one sink
//! (a webhook endpoint, a bridged platform, an address's requests for one link) holds at most `per_sink` of those places.
//! A job past any bound is refused `overloaded` with a retry-after; nothing waits without a
//! bound.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rtk_types::DurationMs;
use tokio::sync::Semaphore;

use crate::error::{BrokerError, BrokerResult};

/// The work a pool runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PoolClass {
    /// Member-delivery, ping and egress webhook dispatch.
    Webhooks,
    /// Bridge posting.
    Bridges,
    /// Notify delivery.
    Notify,
    /// Link serving.
    Links,
}

/// One bounded pool.
#[derive(Clone)]
pub(crate) struct WorkerPool(Arc<Pool>);

struct Pool {
    running: Semaphore,
    waiting: AtomicUsize,
    queue: usize,
    per_sink: usize,
    sinks: Mutex<HashMap<Vec<u8>, usize>>,
    retry_after: DurationMs,
}

/// A sink's place in the pool, given back on drop.
struct Share<'a> {
    pool: &'a Pool,
    sink: &'a [u8],
}

impl Drop for Share<'_> {
    fn drop(&mut self) {
        let mut sinks = self.pool.sinks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = sinks.get_mut(self.sink) {
            *count -= 1;
            if *count == 0 {
                sinks.remove(self.sink);
            }
        }
    }
}

/// A place in the waiting queue, given back on drop (also when the waiting job is cancelled).
struct Waiting<'a>(&'a Pool);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::AcqRel);
    }
}

impl WorkerPool {
    pub(crate) fn new(
        workers: usize,
        queue: usize,
        per_sink: usize,
        retry_after: DurationMs,
    ) -> Self {
        Self(Arc::new(Pool {
            running: Semaphore::new(workers),
            waiting: AtomicUsize::new(0),
            queue,
            per_sink,
            sinks: Mutex::new(HashMap::new()),
            retry_after,
        }))
    }

    /// Run `job` for `sink` within the pool's bounds; `overloaded` when the sink's share or the
    /// pool's queue is full.
    pub(crate) async fn run<T>(
        &self,
        sink: &[u8],
        job: impl Future<Output = T>,
    ) -> BrokerResult<T> {
        self.run_before(sink, None, job).await
    }

    /// Bound the wait for a worker without cancelling a job already handed to it.
    pub(crate) async fn run_before<T>(
        &self,
        sink: &[u8],
        deadline: Option<tokio::time::Instant>,
        job: impl Future<Output = T>,
    ) -> BrokerResult<T> {
        let pool = &*self.0;
        let overloaded = || BrokerError::Overloaded {
            retry_after: pool.retry_after,
        };
        let _share = {
            let mut sinks = pool.sinks.lock().unwrap_or_else(|e| e.into_inner());
            let count = sinks.entry(sink.to_vec()).or_insert(0);
            if *count >= pool.per_sink {
                return Err(overloaded());
            }
            *count += 1;
            Share { pool, sink }
        };
        let waiting = {
            if pool.waiting.fetch_add(1, Ordering::AcqRel) >= pool.queue {
                pool.waiting.fetch_sub(1, Ordering::AcqRel);
                return Err(overloaded());
            }
            Waiting(pool)
        };
        let acquire = pool.running.acquire();
        let _permit = match deadline {
            Some(until) => tokio::time::timeout_at(until, acquire)
                .await
                .map_err(|_| overloaded())?,
            None => acquire.await,
        }
        .map_err(|_| overloaded())?;
        drop(waiting);
        Ok(job.await)
    }
}

/// The broker's pools, one per class.
#[derive(Clone)]
pub(crate) struct Pools {
    webhooks: WorkerPool,
    bridges: WorkerPool,
    notify: WorkerPool,
    links: WorkerPool,
}

impl Pools {
    pub(crate) fn new(
        workers: usize,
        queue: usize,
        per_sink: usize,
        retry_after: DurationMs,
    ) -> Self {
        let pool = || WorkerPool::new(workers, queue, per_sink, retry_after);
        Self {
            webhooks: pool(),
            bridges: pool(),
            notify: pool(),
            links: pool(),
        }
    }

    pub(crate) fn get(&self, class: PoolClass) -> &WorkerPool {
        match class {
            PoolClass::Webhooks => &self.webhooks,
            PoolClass::Bridges => &self.bridges,
            PoolClass::Notify => &self.notify,
            PoolClass::Links => &self.links,
        }
    }
}
