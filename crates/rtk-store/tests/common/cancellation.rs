use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::{Generation, Seq, SpaceId};
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

struct Ready(Arc<tokio::sync::Notify>);
impl Wake for Ready {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

pub async fn conformance<P: PrimaryStore>(primary: &P) {
    let space = SpaceId::from_bytes([119; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([119; 32]));
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut txn = primary.sequenced(space, lease).await.unwrap();
    txn.append_ciphertext(DedupKey([119; 32]), vec![119])
        .await
        .unwrap();
    let mut cancelled = false;
    for n in 1..=16u8 {
        let ready = Arc::new(tokio::sync::Notify::new());
        let waker = Waker::from(Arc::new(Ready(ready.clone())));
        let mut operation = Box::pin(txn.put(StateTable::Registers, DedupKey([n; 32]), vec![n]));
        match operation.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Ready(result) => result.unwrap(),
            Poll::Pending => {
                // Wait for a response wake without polling the operation to completion.
                // Cancellation after I/O but before the caller receives its result must
                // invalidate the transaction, including already staged writes.
                tokio::time::timeout(std::time::Duration::from_secs(3), ready.notified())
                    .await
                    .unwrap();
                drop(operation);
                cancelled = true;
                break;
            }
        }
    }
    assert!(
        cancelled,
        "the fixture must reach an asynchronous operation"
    );
    assert!(
        txn.commit().await.is_err(),
        "a cancelled operation must poison the transaction"
    );
    assert!(
        primary
            .read_space_from(space, Seq(0), 10)
            .await
            .unwrap()
            .is_empty()
    );
}

pub async fn apply_conformance<P: JournalApplier>(primary: &P) {
    let scope = Scope::Deployment;
    let mut txn = primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await
        .unwrap();
    txn.put(DedupKey([119; 32]), vec![119]).await.unwrap();
    let mut cancelled = false;
    for n in 1..=16u8 {
        let ready = Arc::new(tokio::sync::Notify::new());
        let waker = Waker::from(Arc::new(Ready(ready.clone())));
        let mut operation = Box::pin(txn.put(DedupKey([n; 32]), vec![n]));
        match operation.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Ready(result) => result.unwrap(),
            Poll::Pending => {
                tokio::time::timeout(std::time::Duration::from_secs(3), ready.notified())
                    .await
                    .unwrap();
                drop(operation);
                cancelled = true;
                break;
            }
        }
    }
    assert!(cancelled);
    assert!(txn.commit().await.is_err());
    assert!(
        primary
            .state(JournalKind::Authority, scope, DedupKey([119; 32]))
            .await
            .unwrap()
            .is_none()
    );
}
