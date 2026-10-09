//! §6.9: an approval is consumed by the same append as its attempt, including crash replay.
#![cfg(feature = "postgres")]
mod common;
use common::*;
use rtk_proto::{
    ApprovalDigest, AttemptAck, AttemptAppend, AttemptEvent, EvidenceEvent, Frame, SendAccepted,
};
use rtk_types::{EffectClass, Generation, Outcome, RequestId, SpaceId};

on_both! {
    concurrent_attempts_cannot_consume_one_approval_twice => consume_once;
    approval_consumption_survives_a_crash_before_apply => crash_consumption;
}

fn approved(
    id: &Identity,
    space: SpaceId,
    request: RequestId,
    digest: ApprovalDigest,
) -> AttemptAppend {
    let mut append = attempt(id, space, request, Generation(1), EffectClass::E3);
    let EvidenceEvent::Attempt(event) = append.event else {
        unreachable!()
    };
    append.event = EvidenceEvent::Attempt(Box::new(
        AttemptEvent::new(event.record().clone(), None, [digest].into()).unwrap(),
    ));
    append
}

async fn claimed(client: &mut Client, id: &Identity) -> (SpaceId, RequestId) {
    let space = create_space(client).await;
    let request = Spec::request(EffectClass::E3);
    open_or_refusal::<SendAccepted>(&client.call(&message(id, space, 0, &request, b"work")).await)
        .unwrap();
    let claim = Spec::claim(
        request.request,
        rtk_proto::StateChange::Claim,
        Generation(1),
    );
    open_or_refusal::<SendAccepted>(&client.call(&message(id, space, 0, &claim, b"claim")).await)
        .unwrap();
    (space, request.request)
}

async fn consume_once(env: Env) {
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let (space, request) = claimed(&mut client, &id).await;
    client.close().await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&id).await.unwrap();
    let digest = ApprovalDigest(rtk_crypto::sha256(b"one independently approved operation"));
    let appends: Vec<_> = (0..8)
        .map(|_| approved(&id, space, request, digest))
        .collect();
    let replies = futures::future::join_all(appends.iter().enumerate().map(|(index, append)| {
        let https = &https;
        async move {
            https
                .frames(vec![Frame::wrap(index as u64 + 1, append).unwrap()])
                .await
                .remove(0)
        }
    }))
    .await;
    let winners: Vec<_> = replies
        .iter()
        .enumerate()
        .filter(|(_, reply)| reply.open::<AttemptAck>().is_ok())
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "the journal fence gives this approval one consumer"
    );
    for (index, reply) in replies.iter().enumerate() {
        if index != winners[0] {
            assert_eq!(refused(reply), Outcome::PolicyDenied);
        }
    }
    let retry = https
        .frames(vec![Frame::wrap(20, &appends[winners[0]]).unwrap()])
        .await;
    assert!(retry[0].open::<AttemptAck>().unwrap().deduplicated);
    assert_eq!(
        env.query_count(Db::Evidence, "SELECT count(*) FROM journal_entries", &[])
            .await,
        1
    );
    broker.stop().await;
}

async fn crash_consumption(env: Env) {
    let config = write_config(&env, &env.path("broker"), "");
    let id = env.org.identity();
    let process = Process::spawn(&config, None, false).await;
    let mut client = Client::connect(process.addr, &env.ca, &id).await;
    let (space, request) = claimed(&mut client, &id).await;
    client.close().await;
    process.stop().await;
    let digest = ApprovalDigest(rtk_crypto::sha256(
        b"approval committed at its attempt append",
    ));
    let append = approved(&id, space, request, digest);
    let mut process = Process::spawn(&config, Some("journal.after_append=crash"), false).await;
    let mut client = Client::connect(process.addr, &env.ca, &id).await;
    assert!(client.try_call(&append).await.is_none());
    assert!(!process.exit().await.success());
    drop(client);
    let process = Process::spawn(&config, None, false).await;
    let mut client = Client::connect(process.addr, &env.ca, &id).await;
    assert!(
        open_or_refusal::<AttemptAck>(&client.call(&append).await)
            .unwrap()
            .deduplicated
    );
    assert_eq!(
        refused(&client.call(&approved(&id, space, request, digest)).await),
        Outcome::PolicyDenied
    );
    client.close().await;
    process.stop().await;
}
