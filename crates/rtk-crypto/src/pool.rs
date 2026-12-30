//! The bounded compute pool for CPU-bound cryptography (§15.1, §22.8 ED-16).
//!
//! Signature verification, HPKE, AEAD over large attachments and Argon2 run here, on a fixed set
//! of std threads fed by a bounded queue, never on the I/O executor. A full queue refuses new
//! work at once ([`PoolError::Saturated`]) so backpressure reaches the caller instead of growing
//! a queue; synchronous callers can instead block for room with [`ComputePool::run`]. A
//! submitted job yields a [`Pending`] that async callers `.await` and sync callers
//! [`wait`](Pending::wait) on. A panicking job is reported as [`PoolError::JobPanicked`]; the
//! worker survives.
//!
//! Ed25519 batches are verified as individual strict verifications spread over the pool rather
//! than with the algebraic batch equation: that equation can accept, with probability about 1/8,
//! an adversarial signature that single verification rejects, which would let two verifiers of the
//! same statement disagree.

use std::future::Future;
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread::JoinHandle;

use rtk_types::{HasOutcome, Outcome};

/// Why a job did not produce its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PoolError {
    /// The queue is full; the caller should report overload rather than wait.
    #[error("compute pool saturated")]
    Saturated,
    /// The pool is shutting down and accepts no work.
    #[error("compute pool shut down")]
    ShutDown,
    /// The job panicked.
    #[error("compute job panicked")]
    JobPanicked,
    /// The worker threads could not be started.
    #[error("compute pool threads could not be spawned")]
    Spawn,
}

impl HasOutcome for PoolError {
    /// `overloaded` when the queue is full; `failed` for every other way a job gets no result.
    fn outcome(&self) -> Outcome {
        match self {
            PoolError::Saturated => Outcome::Overloaded,
            PoolError::ShutDown | PoolError::JobPanicked | PoolError::Spawn => Outcome::Failed,
        }
    }
}

type Job = Box<dyn FnOnce() + Send + 'static>;

/// A fixed set of worker threads behind a bounded job queue.
pub struct ComputePool {
    queue: Option<SyncSender<Job>>,
    workers: Vec<JoinHandle<()>>,
}

impl ComputePool {
    /// Start `threads` workers sharing a queue of at most `queue_capacity` waiting jobs.
    pub fn new(threads: NonZeroUsize, queue_capacity: NonZeroUsize) -> Result<Self, PoolError> {
        let (sender, receiver) = sync_channel::<Job>(queue_capacity.get());
        let receiver = Arc::new(Mutex::new(receiver));
        let mut pool = ComputePool {
            queue: Some(sender),
            workers: Vec::with_capacity(threads.get()),
        };
        for index in 0..threads.get() {
            let receiver = Arc::clone(&receiver);
            let worker = std::thread::Builder::new()
                .name(format!("rtk-compute-{index}"))
                .stack_size(rtk_env::STACK)
                .spawn(move || work(&receiver))
                .map_err(|_| PoolError::Spawn)?;
            pool.workers.push(worker);
        }
        Ok(pool)
    }

    /// Queue `job` if there is room; otherwise refuse with [`PoolError::Saturated`].
    pub fn submit<T, F>(&self, job: F) -> Result<Pending<T>, PoolError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let queue = self.queue.as_ref().ok_or(PoolError::ShutDown)?;
        let (job, pending) = package(job);
        queue.try_send(job).map_err(|error| match error {
            TrySendError::Full(_) => PoolError::Saturated,
            TrySendError::Disconnected(_) => PoolError::ShutDown,
        })?;
        Ok(pending)
    }

    /// Run `job` on the pool and block the calling thread until it finishes, waiting for queue
    /// room if necessary. For synchronous callers only, never from inside a pool job; async code
    /// uses [`submit`](Self::submit).
    pub fn run<T, F>(&self, job: F) -> Result<T, PoolError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let queue = self.queue.as_ref().ok_or(PoolError::ShutDown)?;
        let (job, pending) = package(job);
        queue.send(job).map_err(|_| PoolError::ShutDown)?;
        pending.wait()
    }

    /// Run `job` over every item on the pool, blocking until all finish; results keep the input
    /// order. Use it for batches such as verifying many signatures. Like [`run`](Self::run), it
    /// must not be called from inside a pool job.
    pub fn run_batch<I, T, F>(&self, items: Vec<I>, job: F) -> Result<Vec<T>, PoolError>
    where
        I: Send + 'static,
        T: Send + 'static,
        F: Fn(I) -> T + Send + Sync + 'static,
    {
        let queue = self.queue.as_ref().ok_or(PoolError::ShutDown)?;
        let job = Arc::new(job);
        let mut pending = Vec::with_capacity(items.len());
        for item in items {
            let job = Arc::clone(&job);
            let (packaged, result) = package(move || job(item));
            queue.send(packaged).map_err(|_| PoolError::ShutDown)?;
            pending.push(result);
        }
        pending.into_iter().map(Pending::wait).collect()
    }
}

impl Drop for ComputePool {
    fn drop(&mut self) {
        // Closing the queue lets workers drain what is queued and exit.
        self.queue = None;
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

fn work(receiver: &Mutex<Receiver<Job>>) {
    loop {
        let job = lock(receiver).recv();
        match job {
            Ok(job) => job(),
            Err(_) => return,
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Slot<T> {
    result: Option<Result<T, PoolError>>,
    waker: Option<Waker>,
}

struct Shared<T> {
    slot: Mutex<Slot<T>>,
    done: Condvar,
}

impl<T> Shared<T> {
    /// Store the result, then wake the waiter with the slot unlocked: a waker may poll the
    /// future synchronously, and that poll takes the slot.
    fn complete(&self, result: Result<T, PoolError>) {
        let waker = {
            let mut slot = lock(&self.slot);
            slot.result = Some(result);
            slot.waker.take()
        };
        self.done.notify_all();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// Completes the job's slot exactly once, even if the job is dropped without running.
struct Completer<T>(Option<Arc<Shared<T>>>);

impl<T> Completer<T> {
    fn finish(mut self, result: Result<T, PoolError>) {
        if let Some(shared) = self.0.take() {
            shared.complete(result);
        }
    }
}

impl<T> Drop for Completer<T> {
    fn drop(&mut self) {
        if let Some(shared) = self.0.take() {
            shared.complete(Err(PoolError::ShutDown));
        }
    }
}

fn package<T, F>(job: F) -> (Job, Pending<T>)
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let shared = Arc::new(Shared {
        slot: Mutex::new(Slot {
            result: None,
            waker: None,
        }),
        done: Condvar::new(),
    });
    let completer = Completer(Some(Arc::clone(&shared)));
    let context = rtk_env::log::Context::current();
    let packaged: Job = Box::new(move || {
        let result = catch_unwind(AssertUnwindSafe(|| context.enter(job)))
            .map_err(|_| PoolError::JobPanicked);
        completer.finish(result);
    });
    (packaged, Pending { shared })
}

/// The eventual result of a submitted job: `.await` it, or [`wait`](Pending::wait) for it.
pub struct Pending<T> {
    shared: Arc<Shared<T>>,
}

impl<T> Pending<T> {
    /// Block the calling thread until the job finishes.
    pub fn wait(self) -> Result<T, PoolError> {
        let mut slot = lock(&self.shared.slot);
        loop {
            if let Some(result) = slot.result.take() {
                return result;
            }
            slot = self
                .shared
                .done
                .wait(slot)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

impl<T> Future for Pending<T> {
    type Output = Result<T, PoolError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut slot = lock(&self.shared.slot);
        match slot.result.take() {
            Some(result) => Poll::Ready(result),
            None => {
                slot.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}
