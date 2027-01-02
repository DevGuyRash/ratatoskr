//! Daemon admission notices and global burn propagation (PRD §8.5, §13.9).
#![cfg(unix)]

#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/ops_daemon.rs"]
mod daemon;
#[path = "support/governance.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_types::{HasOutcome, Outcome, RequestId};
use support::{Fixture, WAIT, until};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_join_notices_do_not_block_valid_requests_or_later_daemon_delivery() {
    let f = Fixture::community().await;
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
            space: None,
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

async fn wait_for_keystore_release(path: &std::path::Path) {
    let directory = path.join("endpoint");
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let key = rtk_crypto::MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            match rtk_crypto::FileKeyStore::open(
                &directory.join("keys.rce"),
                rtk_crypto::Unlock::MachineKey(&key),
                &machine,
            ) {
                Ok(store) => {
                    drop(store);
                    break;
                }
                Err(rtk_crypto::KeyStoreError::InUse) => tokio::task::yield_now().await,
                Err(error) => panic!("endpoint keystore after shutdown: {error}"),
            }
        }
    })
    .await
    .expect("the provisioning sessions must release their keystores");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn global_burn_erases_both_daemons_and_later_delivery_survives_restart() {
    // Provision an ordinary two-member MLS space, then hand its durable state to real rtkd
    // processes. All observations and the burn below go through their Unix API sockets.
    let mut f = Fixture::new().await;
    let info = f.members[0].endpoint().space_info(f.space).await.unwrap();
    let text = "message removed from every compliant daemon";
    let id = f.members[0]
        .endpoint()
        .send_text(f.space, info.main_thread, text.into())
        .await
        .unwrap();
    f.members[0]
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(id, WAIT)
        .await
        .unwrap();
    let target = f.members[0].endpoint().sent_ref(id).await.unwrap();
    until(async || f.members[1].endpoint().body(target).await.is_ok()).await;
    f.members.clear();
    let owner_state = f.dirs.remove(0);
    let recipient_state = f.dirs.remove(0);
    wait_for_keystore_release(owner_state.path()).await;
    wait_for_keystore_release(recipient_state.path()).await;
    let owner = daemon::Daemon::start_in(owner_state).await;
    let mut recipient = daemon::Daemon::start_in(recipient_state).await;
    let up = UpRequest {
        broker: Some(f.address.clone()),
        display_name: None,
    };
    for member in [&owner, &recipient] {
        api::completed(member.call::<ops::Up>(&up).await);
        assert_eq!(
            api::completed(
                member
                    .call::<ops::MessageRead>(&MessageRequest { message: target })
                    .await
            )
            .text
            .as_deref(),
            Some(text)
        );
    }
    let burned = api::completed(
        owner
            .call::<ops::Burn>(&BurnRequest {
                message: target,
                preserve_for_report: None,
            })
            .await,
    );
    assert!(burned.seq > target.seq);
    for member in [&owner, &recipient] {
        until(async || {
            matches!(
                member
                    .call::<ops::MessageRead>(&MessageRequest { message: target })
                    .await
                    .reply,
                Reply::Reported {
                    outcome: Outcome::TargetBurned,
                    ..
                }
            )
        })
        .await;
        assert!(
            api::completed(
                member
                    .call::<ops::MessageSearch>(&SearchRequest {
                        space: Some(f.space),
                        query: text.into(),
                        page: PageRequest {
                            space: Some(f.space),
                            cursor: None,
                            limit: 10
                        },
                    })
                    .await
            )
            .items
            .is_empty()
        );
    }
    let later = "delivery after the global burn";
    let queued = recipient
        .call::<ops::MessageSend>(&MessageSendRequest {
            space: f.space,
            thread: Some(info.main_thread),
            text: later.into(),
            idempotency_key: RequestId::from_bytes([187; 16]),
            reply_to: None,
            automatic: None,
            quote: None,
            mentions: vec![],
            role_mentions: Vec::new(),
            audience: Vec::new(),
            refs: vec![],
            attachments: vec![],
            wake: rtk_types::WakeLevel::None,
            wake_targets: vec![],
            retention: None,
            burn: None,
            derivative_policy: None,
        })
        .await;
    assert!(
        matches!(
            queued.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                }
        ),
        "{queued:?}"
    );
    let search = SearchRequest {
        space: Some(f.space),
        query: later.into(),
        page: PageRequest {
            space: Some(f.space),
            cursor: None,
            limit: 10,
        },
    };
    for member in [&owner, &recipient] {
        until(async || {
            !api::completed(member.call::<ops::MessageSearch>(&search).await)
                .items
                .is_empty()
        })
        .await;
    }
    // The owner's post-burn MLS update precedes this message in its outbox. Receiving
    // it proves the recipient merged the update before its durable state is restarted.
    let barrier = "owner delivery after the burn update";
    let queued = owner
        .call::<ops::MessageSend>(&MessageSendRequest {
            space: f.space,
            thread: Some(info.main_thread),
            text: barrier.into(),
            idempotency_key: RequestId::from_bytes([188; 16]),
            reply_to: None,
            automatic: None,
            quote: None,
            mentions: vec![],
            role_mentions: Vec::new(),
            audience: Vec::new(),
            refs: vec![],
            attachments: vec![],
            wake: rtk_types::WakeLevel::None,
            wake_targets: vec![],
            retention: None,
            burn: None,
            derivative_policy: None,
        })
        .await;
    assert!(
        matches!(
            queued.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                }
        ),
        "{queued:?}"
    );
    until(async || {
        !api::completed(
            recipient
                .call::<ops::MessageSearch>(&SearchRequest {
                    query: barrier.into(),
                    ..search.clone()
                })
                .await,
        )
        .items
        .is_empty()
    })
    .await;
    recipient.restart().await;
    api::completed(recipient.call::<ops::Up>(&up).await);
    let reread = recipient
        .call::<ops::MessageRead>(&MessageRequest { message: target })
        .await;
    assert!(
        matches!(
            reread.reply,
            Reply::Reported {
                outcome: Outcome::TargetBurned,
                ..
            }
        ),
        "{reread:?}"
    );
    assert_eq!(
        api::completed(recipient.call::<ops::MessageSearch>(&search).await)
            .items
            .len(),
        1
    );
    drop(owner);
    drop(recipient);
    f.close().await;
}
