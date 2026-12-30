//! Private request framing, §17.5. No diagnostic header on ordinary frames or secret chunks.
use rtk_crypto::log::{Context, Story};
use rtk_ipc::{IpcError, read_call, read_frame, write_call, write_frame};
use tokio::io::duplex;

#[tokio::test]
async fn local_calls_keep_their_story_and_payload_bounds() {
    let (mut client, mut server) = duplex(256);
    let id = Story::fresh();
    Context::incoming(Some(id))
        .scope(write_call(&mut client, b"data", 4))
        .await
        .unwrap();
    write_frame(&mut client, b"next", 4).await.unwrap();
    let (context, data) = read_call(&mut server, 4).await.unwrap();
    assert_eq!(context.story(), Some(id));
    assert_eq!(data.as_slice(), b"data");
    assert_eq!(read_frame(&mut server, 4).await.unwrap(), b"next");
    Context::incoming(Some(id))
        .scope(write_call(&mut client, b"large", 5))
        .await
        .unwrap();
    assert!(matches!(
        read_call(&mut server, 4).await,
        Err(IpcError::FrameTooLarge { size: 5, limit: 4 })
    ));
}

#[tokio::test]
async fn two_interleaved_operations_restore_their_context() {
    let a = Story::fresh();
    let b = Story::fresh();
    let current = || Context::current().story();
    let task = || async {
        tokio::task::yield_now().await;
        current()
    };
    let observed = tokio::join!(
        Context::incoming(Some(a)).scope(task()),
        Context::incoming(Some(b)).scope(task())
    );
    assert_eq!(observed, (Some(a), Some(b)));
    assert!(current().is_none());
}

proptest::proptest! {
    #[test]
    fn request_framing_never_exceeds_the_payload_limit(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..256)) {
        let runtime=tokio::runtime::Builder::new_current_thread().build().unwrap();
        let mut input=bytes.as_slice();
        if let Ok((_,frame))=runtime.block_on(read_call(&mut input,64)){
            proptest::prop_assert!(frame.len()<=64);
        }
    }
}
