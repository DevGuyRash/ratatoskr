//! Daemon admission notices and global burn propagation (PRD §8.5, §13.9).
#![cfg(unix)]

#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_types::{HasOutcome, Outcome, RequestId};
use support::{Fixture, WAIT, until};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_join_notices_do_not_block_valid_requests_or_later_daemon_delivery() {
    let f = Fixture::new().await;
    f.publish_card().await;
    let owner = f.members[0].endpoint();
    let requester = f.members[2].endpoint();
    let sender = f.members[2].sequencer().await.unwrap();
    let stale_id = RequestId::from_bytes([181; 16]);
    let stale = requester
        .prepare_join_request_with_key(
            f.space,
            stale_id,
            owner.admission_public_key(f.space).await.unwrap(),
            "stale key".into(),
        )
        .await
        .unwrap();
    let rotated = owner.rotate_admission_key(f.space).await.unwrap();
    f.members[0]
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(rotated, WAIT)
        .await
        .unwrap();
    let key = owner.admission_public_key(f.space).await.unwrap();
    let mismatched_id = RequestId::from_bytes([182; 16]);
    let mismatched = requester
        .prepare_join_request_with_key(
            f.space,
            mismatched_id,
            key.clone(),
            "mismatched request id".into(),
        )
        .await
        .unwrap();
    let other_space = rtk_types::SpaceId::from_bytes([183; 16]);
    let wrong_space = requester
        .prepare_join_request_with_key(
            other_space,
            RequestId::from_bytes([184; 16]),
            rtk_sdk::AdmissionPublicKey {
                space: other_space,
                ..key.clone()
            },
            "another space".into(),
        )
        .await
        .unwrap();
    for (id, sealed) in [
        (RequestId::from_bytes([180; 16]), vec![0xff]),
        (stale_id, stale),
        (RequestId::from_bytes([185; 16]), mismatched),
        (RequestId::from_bytes([184; 16]), wrong_space),
    ] {
        sender
            .join_request(f.space, id, sealed, None, None, WAIT)
            .await
            .unwrap();
    }
    let valid_id = RequestId::from_bytes([186; 16]);
    let sealed = requester
        .prepare_join_request_with_key(f.space, valid_id, key, "untrusted admission note".into())
        .await
        .unwrap();
    sender
        .join_request(f.space, valid_id, sealed, None, None, WAIT)
        .await
        .unwrap();
    until(async || owner.join_request_info(valid_id).await.is_ok()).await;
    assert_eq!(
        owner.join_request_info(valid_id).await.unwrap().note,
        "untrusted admission note"
    );
    let requests = owner.join_requests(f.space).await.unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].request, valid_id);
    // A member without admit/invite must skip even a well-formed request sealed to the holder.
    assert!(
        f.members[1]
            .endpoint()
            .join_requests(f.space)
            .await
            .unwrap()
            .is_empty()
    );
    let controller = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let response = controller
        .call::<ops::JoinApprove>(&JoinDecisionRequest {
            request: valid_id,
            approve: false,
            proposal: None,
        })
        .await;
    assert!(
        matches!(
            response.reply,
            Reply::Reported {
                outcome: Outcome::DurablyQueued,
                ..
            }
        ),
        "{response:?}"
    );
    let info = owner.space_info(f.space).await.unwrap();
    let id = f.members[1]
        .endpoint()
        .send_text(
            f.space,
            info.main_thread,
            "delivery after join notices".into(),
        )
        .await
        .unwrap();
    f.members[1]
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(id, WAIT)
        .await
        .unwrap();
    let message = f.members[1].endpoint().sent_ref(id).await.unwrap();
    until(async || owner.body(message).await.is_ok()).await;
    assert!(owner.space_info(f.space).await.unwrap().cursor >= message.seq);
    assert_eq!(
        f.members[1]
            .endpoint()
            .join_request_info(valid_id)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    controller.close().await;
    drop(sender);
    f.close().await;
}
