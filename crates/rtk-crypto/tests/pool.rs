//! The bounded compute pool (§15.1, ED-16; SEC-15.1-COMPUTE-POOL).

use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::pin;
use std::sync::Arc;
use std::sync::mpsc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::Thread;

use rtk_crypto::{ComputePool, KeyClass, PoolError, SeededRng, SigningKey, StatementClass};

const STATEMENT: StatementClass = StatementClass::new("ratatoskr.test", KeyClass::Device);

fn pool(threads: usize, queue: usize) -> ComputePool {
    ComputePool::new(
        NonZeroUsize::new(threads).unwrap(),
        NonZeroUsize::new(queue).unwrap(),
    )
    .unwrap()
}

/// A minimal executor: poll, park until woken, repeat.
fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        std::thread::park();
    }
}

#[test]
fn jobs_return_results_to_blocking_and_async_callers() {
    let pool = pool(2, 4);
    assert_eq!(pool.run(|| 6 * 7), Ok(42));
    let pending = pool.submit(|| "done".to_owned()).unwrap();
    assert_eq!(block_on(pending), Ok("done".to_owned()));
    let waited = pool.submit(|| 1 + 1).unwrap().wait();
    assert_eq!(waited, Ok(2));
}

#[test]
fn a_full_queue_refuses_new_work_instead_of_growing() {
    let pool = pool(1, 1);
    let (release, gate) = mpsc::channel::<()>();
    let (started_tx, started) = mpsc::channel::<()>();
    // Occupy the only worker until released.
    let busy = pool
        .submit(move || {
            started_tx.send(()).unwrap();
            gate.recv().unwrap();
            "busy"
        })
        .unwrap();
    started.recv().unwrap();
    // One job fits in the queue; the next is refused at once.
    let queued = pool.submit(|| "queued").unwrap();
    assert_eq!(pool.submit(|| "overflow").err(), Some(PoolError::Saturated));

    release.send(()).unwrap();
    assert_eq!(busy.wait(), Ok("busy"));
    assert_eq!(queued.wait(), Ok("queued"));
    // Room again.
    assert_eq!(pool.run(|| "after"), Ok("after"));
}

#[test]
fn a_panicking_job_is_reported_and_the_pool_keeps_working() {
    let pool = pool(1, 2);
    let result: Result<(), PoolError> = pool.run(|| panic!("job failure"));
    assert_eq!(result, Err(PoolError::JobPanicked));
    assert_eq!(pool.run(|| 5), Ok(5));
}

#[test]
fn signature_batches_are_verified_individually_in_order() {
    let pool = pool(4, 8);
    let mut rng = SeededRng::from_u64(60);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let public = key.verifying_key();
    let items: Vec<(u64, rtk_crypto::Signature)> = (0..32u64)
        .map(|n| (n, key.sign(STATEMENT, &n).unwrap()))
        .map(|(n, signature)| {
            if n == 13 {
                (n + 1, signature)
            } else {
                (n, signature)
            }
        })
        .collect();
    let results = pool
        .run_batch(items, move |(value, signature)| {
            public.verify(STATEMENT, &value, &signature).is_ok()
        })
        .unwrap();
    assert_eq!(results.len(), 32);
    for (index, ok) in results.into_iter().enumerate() {
        assert_eq!(ok, index != 13, "item {index}");
    }
}

#[test]
fn dropping_the_pool_finishes_queued_work() {
    let pool = pool(1, 8);
    let pending: Vec<_> = (0..8)
        .map(|n| pool.submit(move || n * 2).unwrap())
        .collect();
    drop(pool);
    let results: Vec<_> = pending.into_iter().map(|p| p.wait().unwrap()).collect();
    assert_eq!(results, (0..8).map(|n| n * 2).collect::<Vec<_>>());
}
