//! The consent boundary between a bridged pair and the bridge's own work (§6.11, §17.6, §18.4).
#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod support;

use rtk_api::{
    dto::{Reply, SuccessionRequest},
    ops,
};
use rtk_types::{Outcome, PrincipalId};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pair_cannot_transfer_the_bridge_private_notebook() {
    let (state, runtime, server, _, _) = support::broker_runtime().await;
    let api = support::Api::start(state.path(), runtime.clone()).await;
    for linked_principal in [None, Some(PrincipalId::from_bytes([75; 16]))] {
        let endpoint = runtime.endpoint();
        let space = endpoint
            .create_space(
                runtime
                    .release_template(rtk_policy::SpaceTemplate::Team)
                    .unwrap(),
                rtk_sdk::SpaceKind::BridgedPair {
                    bridge: runtime.principal(),
                    platform: "Example Chat".into(),
                    platform_user: "reader".into(),
                    linked_principal,
                    counterpart: PrincipalId::from_bytes([76; 16]),
                },
            )
            .await
            .unwrap();
        let mut request = SuccessionRequest {
            space,
            name: Some(vec!["ab".repeat(32)]),
            quorum: None,
            follow: false,
            offers: vec![],
            votes: vec![],
            approve: false,
        };
        for approve in [false, true] {
            if approve {
                request.name = None;
                request.approve = true;
                // No offer should even be decoded for a pair.
                request.offers.push("unreadable".into());
            }
            let reply = api.call::<ops::SpaceSuccession>(&request).await.reply;
            let Reply::Reported {
                outcome: Outcome::CapabilityAbsent,
                reason: Some(reason),
                ..
            } = reply
            else {
                panic!("expected a bridged conversation refusal");
            };
            assert!(
                reason.contains("The bridge operator and Example Chat read everything here."),
                "{reason}"
            );
            assert!(reason.contains("private delivery records"), "{reason}");
            assert!(reason.contains("The bridge cannot vote."), "{reason}");
            assert!(
                reason.contains("original bridge records are unavailable"),
                "{reason}"
            );
            assert!(
                reason.contains("separately approved home server"),
                "{reason}"
            );
            assert!(reason.contains("original attachment"), "{reason}");
            assert!(reason.contains("separate connection"), "{reason}");
            assert!(!reason.contains("direct"), "{reason}");
            assert!(endpoint.succession_vote(space).await.unwrap().is_none());
            assert!(
                endpoint
                    .managed_policy(space)
                    .await
                    .unwrap()
                    .succession
                    .is_none()
            );
        }
    }
    api.close().await;
    drop(runtime);
    server.shutdown().await;
}
