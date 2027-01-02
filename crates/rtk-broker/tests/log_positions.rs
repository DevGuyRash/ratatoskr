//! A member applies a space's log in order, so the broker leaves it no position without an
//! explanation (PRD §6.3, §8.5, §8.6).
mod common;
use common::*;
use rtk_broker::burn_feed::{Page, Query};
use rtk_proto::{Frame, HeaderBurnClass, SendAccepted, Signed};
use rtk_types::{BurnClass, BurnTrigger, DurationMs, MessageRef, Outcome, SpaceId, Timestamp};

on_both! {
    every_position_reaches_a_member_that_comes_back => positions;
    no_burn_removes_a_commit_or_a_change_of_authority => kept;
}

async fn post(
    client: &mut Client,
    space: SpaceId,
    epoch: u64,
    spec: &Spec,
    alter: impl FnOnce(&mut rtk_proto::PublicHeader),
) -> Result<SendAccepted, Outcome> {
    let id = client.id.clone();
    let header = altered_header(&id, space, spec, b"event burn", alter);
    open_or_refusal(
        &client
            .call(&message_with(header, space, epoch, b"event burn"))
            .await,
    )
}

fn sequenced(accepted: &SendAccepted) -> (MessageRef, Timestamp) {
    let annotation = &accepted.annotation.statement;
    (annotation.message_ref(), annotation.delivered_at)
}

/// Wait until the broker published the burn of `target`.
async fn burned(client: &mut Client, broker: &rtk_crypto::VerifyingKey, target: MessageRef) {
    tokio::time::timeout(WAIT, async {
        loop {
            let query = Query {
                witnessed: None,
                space: target.space,
                after: 0,
                nonce: [36; 32],
            };
            let frame = client.corr_frame(Frame {
                cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
                op: "burn.sync".into(),
                corr: 0,
                body: rtk_codec::to_vec(&Signed::sign(query, &client.id.key).unwrap()).unwrap(),
            });
            let response = client.call_frame(frame).await;
            let page: Signed<Page> = rtk_codec::from_slice(&response.body).unwrap();
            if page.verify(broker).unwrap().entries.iter().any(|entry| {
                let proof = &entry.verify(broker).unwrap().proof;
                proof
                    .as_ref()
                    .is_some_and(|(proof, _)| proof.statement.seq == target.seq)
            }) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the burn is published");
}

/// PRD §6.3, §8.5, §8.6: a member applies the log in order, so the broker leaves it no position
/// without an explanation: the header of a message for others, and for a burned one the notice
/// with the proof that names it.
async fn positions(env: Env) {
    let broker = env.start(Start::default()).await;
    let (id, guest) = (env.org.identity(), env.org.identity());
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    let (space, added) = space_with(&mut owner, &mut [&mut member]).await;
    member.close().await;
    let mut gone = Vec::new();
    for _ in 0..3 {
        let sent = post(&mut owner, space, 1, &Spec::text(), |header| {
            header.burn_class = HeaderBurnClass {
                triggers: BurnClass::new([BurnTrigger::AfterDuration {
                    after: DurationMs::from_millis(200),
                }]),
                hide_until_floor: false,
            };
        })
        .await
        .unwrap();
        gone.push(sequenced(&sent).0);
    }
    let mut private = Spec::text();
    private.audience = rtk_proto::Audience::Principals([id.principal].into());
    let private = sequenced(&post(&mut owner, space, 1, &private, |_| {}).await.unwrap()).0;
    for target in &gone {
        burned(&mut owner, &broker.key, *target).await;
    }
    let last = sequenced(
        &post(&mut owner, space, 1, &Spec::text(), |_| {})
            .await
            .unwrap(),
    )
    .0;

    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    resume(&mut member, space, added).await;
    let mut explained = std::collections::BTreeSet::new();
    // The notices come first, so the last message is not necessarily the last item.
    while !(added + 1..=last.seq.0).all(|seq| explained.contains(&seq)) {
        let [item] = &items(&mut member, 1, WAIT).await[..] else {
            panic!(
                "no explanation for a position: {explained:?} up to {}",
                last.seq.0
            );
        };
        explained.insert(item.seq());
        match item {
            Item::Notice(notice) => {
                if let Some((tombstone, annotation)) = notice.burn_proof.as_deref() {
                    let named = tombstone
                        .verify(&broker.key)
                        .unwrap()
                        .message_ref()
                        .unwrap();
                    assert_eq!(annotation.verify(&broker.key).unwrap().message_ref(), named);
                    assert!(gone.contains(&named));
                    explained.insert(named.seq.0);
                }
            }
            Item::Message(deliver) => {
                let reference = deliver.annotation.statement.message_ref();
                assert!(!gone.contains(&reference));
                assert_eq!(deliver.mls.is_empty(), reference == private);
            }
            Item::Welcome(_) => {}
        }
    }
    member.close().await;
    owner.close().await;
    broker.stop().await;
}

/// A member that was away could not follow the group past a missing commit, and would hold another
/// state than the rest without a change of authority. Their sender may not burn them either.
async fn kept(env: Env) {
    let broker = env.start(Start::default()).await;
    let (id, guest) = (env.org.identity(), env.org.identity());
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    let (space, added) = space_with(&mut owner, &mut [&mut member]).await;
    member.close().await;
    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    resume(&mut member, space, added - 1).await;
    let welcome = items(&mut member, 1, WAIT).await.remove(0);
    let commit = welcome.annotation().statement.message_ref();
    let mut control = Spec::text();
    control.kind = rtk_types::Kind::Control;
    control.op_class = rtk_types::OpClass::Control;
    // A title, for example: a control that changes no authority.
    let mut title = control.clone();
    title.op_class = rtk_types::OpClass::Inform;
    title.idempotency = random16();
    let title = sequenced(&post(&mut owner, space, 1, &title, |_| {}).await.unwrap()).0;
    let control = sequenced(&post(&mut owner, space, 1, &control, |_| {}).await.unwrap()).0;
    let text = sequenced(
        &post(&mut owner, space, 1, &Spec::text(), |_| {})
            .await
            .unwrap(),
    )
    .0;
    for (target, expected) in [
        (commit, Err(Outcome::PolicyDenied)),
        (control, Err(Outcome::PolicyDenied)),
        (title, Ok(())),
        (text, Ok(())),
    ] {
        let request = rtk_broker::wire::BurnSubmit {
            request: Signed::sign(
                rtk_proto::BurnRequest {
                    target,
                    requester: id.device,
                    requested_at: now(),
                },
                &id.key,
            )
            .unwrap(),
        };
        let answer = open_or_refusal::<rtk_broker::wire::AuthorityAck>(&owner.call(&request).await);
        assert_eq!(answer.map(drop), expected, "{target:?}");
    }
    member.close().await;
    owner.close().await;
    broker.stop().await;
}
