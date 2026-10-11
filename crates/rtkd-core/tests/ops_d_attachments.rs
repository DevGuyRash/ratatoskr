#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod support;
use rtk_api::{dto::*, ops};
use support::{Api, completed};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_blob_transport_seals_uploads_and_the_router_reads_authenticated_ranges() {
    let (state, runtime, server, space, info) = support::broker_runtime().await;
    let client = runtime.sequencer().await.unwrap();
    let bytes: Vec<u8> = (0..3 * rtk_crypto::CHUNK_SIZE)
        .map(|index| (index % 251) as u8)
        .collect();
    let prepared = runtime
        .endpoint()
        .prepare_attachment(
            space,
            std::io::Cursor::new(bytes.clone()),
            "native.bin".into(),
            "application/octet-stream".into(),
            bytes.len() as u64,
            client.as_ref(),
        )
        .await
        .unwrap();
    let mut compose = rtk_sdk::Compose::new(
        space,
        info.main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "native attachment".into(),
            supersedes: None,
        }),
    );
    compose.attachments.push(prepared);
    let id = runtime.endpoint().send(compose).await.unwrap();
    if let Err(error) = client
        .wait_accepted(id, std::time::Duration::from_secs(20))
        .await
    {
        panic!(
            "send {error}; status {:?}; startup {:?}; outbox {:?}",
            *client.status().borrow(),
            runtime.endpoint().startup_state(),
            runtime.endpoint().outbox_status(id).await.unwrap()
        );
    }
    let message = runtime.endpoint().sent_ref(id).await.unwrap();
    let api = Api::start(state.path(), runtime.clone()).await;
    for (offset, length) in [(0, 100), (65520, 100), (131072, 65536)] {
        let range = completed(
            api.call::<ops::AttachmentRead>(&AttachmentReadRequest {
                message,
                index: 0,
                offset,
                length,
            })
            .await,
        );
        assert_eq!(
            range.data,
            bytes[offset as usize..offset as usize + length as usize]
        );
        assert_eq!(range.complete, offset + length as u64 == bytes.len() as u64);
    }
    let response = api
        .call::<ops::AttachmentRead>(&AttachmentReadRequest {
            message,
            index: 0,
            offset: bytes.len() as u64,
            length: 1,
        })
        .await;
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::NotFound,
            ..
        }
    ));
    runtime.endpoint().burn_local(message).await.unwrap();
    assert!(matches!(
        api.call::<ops::AttachmentRead>(&AttachmentReadRequest {
            message,
            index: 0,
            offset: 0,
            length: 1
        })
        .await
        .reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::TargetBurned,
            ..
        }
    ));
    api.close().await;
    drop(client);
    drop(runtime);
    server.shutdown().await;
}
