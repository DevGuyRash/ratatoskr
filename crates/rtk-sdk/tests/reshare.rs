//! Re-sharing with a newcomer against a dishonest member (PRD §7.3, §9.4): the newcomer checks the
//! author's commitment and signature itself, whatever the member who shares sends it.
mod common;
use common::{Member, introduce, join};
use rtk_crypto::FrankingKey;
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    Audience, ExternalPayload, Payload, PrincipalKind, SealedBody, SignedAnnotation, SignedHeader,
    TextPayload,
};
use rtk_sdk::{BrokerClient, Compose, SpaceKind};
use rtk_types::{MessageRef, PrincipalId, RequestId, SpaceId};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(20);

/// A shared message as it travels.
#[derive(serde::Serialize)]
struct Original {
    author: PrincipalId,
    header: SignedHeader,
    annotation: SignedAnnotation,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}

fn text(text: &str) -> Payload {
    Payload::Text(TextPayload {
        text: text.into(),
        supersedes: None,
    })
}

async fn send(member: &Member, client: &BrokerClient, compose: Compose) -> MessageRef {
    let id = member.endpoint.send(compose).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    member.endpoint.sent_ref(id).await.unwrap()
}

async fn received(member: &Member, space: SpaceId, message: MessageRef) {
    common::eventually(&member.endpoint, || async {
        member.endpoint.space_info(space).await.unwrap().cursor >= message.seq
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_refuses_words_the_author_did_not_send() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let author = Member::enroll(&pki, 16001, PrincipalKind::Human).await;
    let sharer = Member::enroll(&pki, 16002, PrincipalKind::Human).await;
    let newcomer = Member::enroll(&pki, 16003, PrincipalKind::Human).await;
    introduce(&author, &sharer).await;
    introduce(&author, &newcomer).await;
    introduce(&sharer, &newcomer).await;
    let a = BrokerClient::start(author.endpoint.clone(), broker.connector());
    let s = BrokerClient::start(sharer.endpoint.clone(), broker.connector());
    let n = BrokerClient::start(newcomer.endpoint.clone(), broker.connector());
    for client in [&a, &s, &n] {
        client.connected(WAIT).await.unwrap();
    }
    let space = author
        .endpoint
        .create_named_space(
            pki.template(SpaceTemplate::Team),
            SpaceKind::Group,
            rtk_sdk::space_management::CreationOptions {
                name: "shared history".into(),
                policy: None,
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                retention: None,
                group: rtk_mls::GroupPolicy {
                    history: rtk_mls::HistoryPolicy::ReShare,
                    ..Default::default()
                },
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
        )
        .await
        .unwrap();
    join(&pki, &author, &a, &sharer, space).await;
    let thread = author.endpoint.space_info(space).await.unwrap().main_thread;
    let said = send(&author, &a, Compose::new(space, thread, text("said"))).await;
    received(&sharer, space, said).await;
    join(&pki, &author, &a, &newcomer, space).await;
    common::confirm_growth(&sharer, space).await;

    let to = std::collections::BTreeSet::from([newcomer.principal]);
    let honest = sharer
        .endpoint
        .reshare(
            vec![said],
            to.clone(),
            RequestId::from_bytes([1; 16]),
            [1; 32],
        )
        .await
        .unwrap()[0];
    s.wait_accepted(honest, WAIT).await.unwrap();
    let honest = sharer.endpoint.sent_ref(honest).await.unwrap();
    received(&newcomer, space, honest).await;
    let body = newcomer.endpoint.body(honest).await.unwrap();
    assert_eq!(body.payload, text("said"));
    let shared = body.shared.unwrap();
    assert_eq!((shared.original, shared.author), (said, author.principal));
    assert!(shared.author_verified);

    let item = broker
        .log(space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.seq == said.seq)
        .unwrap();
    let forge = |author: PrincipalId, words: &str| {
        let body = SealedBody::new(text(words), FrankingKey::from_bytes([7; 32]));
        let mut compose = Compose::new(
            space,
            thread,
            Payload::External(ExternalPayload {
                source: "ratatoskr:re-share".into(),
                event_id: said.seq.0.to_string(),
                content: rtk_codec::to_vec(&Original {
                    author,
                    header: item.header.clone(),
                    annotation: item.annotation.clone(),
                    body: body.encode().unwrap().to_vec(),
                })
                .unwrap(),
                received_at: sharer.endpoint.now(),
            }),
        );
        compose.audience = Audience::Principals(to.clone());
        compose
    };
    // The author's genuine header under other words. The sharer's own endpoint refuses its local
    // copy too, so the entry fails there, and the message is in the log all the same.
    let before = broker.log(space).await.len();
    let forged = sharer
        .endpoint
        .send(forge(author.principal, "never said"))
        .await
        .unwrap();
    let _ = s.wait_accepted(forged, WAIT).await;
    common::eventually(&sharer.endpoint, || async {
        broker.log(space).await.len() > before
    })
    .await;
    let forged = broker
        .log(space)
        .await
        .last()
        .unwrap()
        .annotation
        .statement
        .message_ref();
    received(&newcomer, space, forged).await;
    assert!(newcomer.endpoint.body(forged).await.is_err());
    let entry = newcomer
        .endpoint
        .history_entry(forged)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(entry.status, rtk_sdk::HistoryStatus::Denied(_)),
        "{:?}",
        entry.status
    );
    // The space goes on.
    let after = send(&sharer, &s, Compose::new(space, thread, text("after"))).await;
    received(&newcomer, space, after).await;
    assert_eq!(
        newcomer.endpoint.body(after).await.unwrap().payload,
        text("after")
    );
}
