//! Offline sending by bundle (PRD §5.1): a member that cannot reach the sequencer writes its
//! sends into a bundle addressed to the sequencer, and a connected member that imports the bundle
//! carries them there, where they are sequenced as their sender's own sends, exactly once.
#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod governance;

use rtk_api::{dto::*, ops};
use rtk_types::Outcome;
use std::time::Duration;

async fn import(api: &api::Api, upload: u8, bundle: &[u8]) -> BundleResult {
    let upload = TransferId([upload; 16]);
    api::completed(
        api.call::<ops::BlobWrite>(&BlobWriteRequest {
            upload,
            offset: 0,
            data: bundle.to_vec(),
            complete: true,
        })
        .await,
    );
    api::completed(
        api.call::<ops::BundleImport>(&BundleImportRequest {
            uploads: vec![upload],
        })
        .await,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connected_importer_carries_offline_sends_to_the_sequencer_once() {
    let fixture = governance::Fixture::with_members(2).await;
    let space = fixture.space;
    let (alice, bob) = (fixture.members[0].clone(), fixture.members[1].clone());
    let thread = bob.endpoint().space_info(space).await.unwrap().main_thread;
    let courier = api::Api::start(fixture.dirs[0].path(), alice.clone()).await;

    // Bob loses the sequencer and writes a send into a bundle addressed to it.
    bob.sequencer().await.unwrap().stop().await.unwrap();
    let id = bob
        .endpoint()
        .send_text(space, thread, "written while offline".into())
        .await
        .unwrap();
    let bundles = bob
        .endpoint()
        .export_bundle(
            space,
            rtk_types::Seq(0),
            rtk_proto::MAX_BUNDLE_LEN,
            rtk_proto::MAX_BUNDLE_ITEMS,
        )
        .await
        .unwrap();
    assert_eq!(bundles.len(), 1);

    // Alice imports it while connected: the outbound send reaches the sequencer.
    let result = import(&courier, 1, &bundles[0]).await;
    assert!(
        !result.outcomes.contains(&Outcome::CapabilityAbsent),
        "{result:?}"
    );
    let delivered = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let found = alice
                .endpoint()
                .search_after(space, "written while offline".into(), None, 10)
                .await
                .unwrap();
            if let Some(message) = found.into_iter().next() {
                break message;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the relayed send is sequenced and delivered");
    let entry = alice
        .endpoint()
        .history_entry(delivered)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.sender, bob.principal(), "sequenced as Bob's own send");

    // Carrying the bundle again sequences nothing new.
    let again = import(&courier, 2, &bundles[0]).await;
    assert!(
        !again.outcomes.contains(&Outcome::CapabilityAbsent),
        "{again:?}"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        alice
            .endpoint()
            .search_after(space, "written while offline".into(), None, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    let _ = id;
    courier.close().await;
    drop((alice, bob));
    fixture.close().await;
}
