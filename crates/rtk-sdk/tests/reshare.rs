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
use rtk_types::{
    DurationMs, HasOutcome, MessageRef, Outcome, PrincipalId, RequestId, RetentionClass, SpaceId,
};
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
    let space = shared_space(&pki, &author).await;
    join(&pki, &author, &a, &sharer, space).await;
    common::confirm_growth(&author, space).await;
    let thread = author.endpoint.space_info(space).await.unwrap().main_thread;
    let said = send(&author, &a, Compose::new(space, thread, text("said"))).await;
    received(&sharer, space, said).await;
    join(&pki, &author, &a, &newcomer, space).await;
    // The sharer sees who joined before it may send to them.
    common::eventually(&sharer.endpoint, || async {
        let info = sharer.endpoint.space_info(space).await.unwrap();
        info.members.contains(&newcomer.principal)
    })
    .await;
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

/// PRD §7.3, §8.8, §12.9: whoever shares a message writes the copy's header. A newcomer takes the
/// copy only if it keeps the limits the author signed, and only under the name of its author.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_refuses_a_copy_that_drops_what_the_author_asked() {
    use rtk_crypto::KeyStore;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let author = Member::enroll(&pki, 16011, PrincipalKind::Human).await;
    let sharer = Member::enroll(&pki, 16012, PrincipalKind::Human).await;
    let newcomer = Member::enroll(&pki, 16013, PrincipalKind::Human).await;
    let stranger = Member::enroll(&pki, 16014, PrincipalKind::Human).await;
    introduce(&author, &sharer).await;
    introduce(&author, &newcomer).await;
    introduce(&sharer, &newcomer).await;
    let a = BrokerClient::start(author.endpoint.clone(), broker.connector());
    let s = BrokerClient::start(sharer.endpoint.clone(), broker.connector());
    let n = BrokerClient::start(newcomer.endpoint.clone(), broker.connector());
    for client in [&a, &s, &n] {
        client.connected(WAIT).await.unwrap();
    }
    let space = shared_space(&pki, &author).await;
    join(&pki, &author, &a, &sharer, space).await;
    common::confirm_growth(&author, space).await;
    let thread = author.endpoint.space_info(space).await.unwrap().main_thread;
    let said = send(&author, &a, Compose::new(space, thread, text("a model"))).await;
    received(&sharer, space, said).await;
    join(&pki, &author, &a, &newcomer, space).await;
    // The sharer sees who joined before it may send to them.
    common::eventually(&sharer.endpoint, || async {
        let info = sharer.endpoint.space_info(space).await.unwrap();
        info.members.contains(&newcomer.principal)
    })
    .await;
    common::confirm_growth(&sharer, space).await;
    let item = broker
        .log(space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.seq == said.seq)
        .unwrap();

    // What the author signed: it expires within the hour and may not be passed on elsewhere.
    let expires = pki
        .now()
        .saturating_add(rtk_types::DurationMs::from_hours(1));
    let expiry = rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime { at: expires }]),
        hide_until_floor: false,
    };
    let policy = rtk_proto::DerivativePolicy {
        snapshot: rtk_proto::DerivativeValue::Deny,
        ..Default::default()
    };
    let original = |signer: &Member| {
        let mut body = SealedBody::new(text("for a while"), FrankingKey::from_bytes([7; 32]));
        body.derivative_policy = policy.clone();
        let bytes = body.encode().unwrap().to_vec();
        let mut header = item.header.statement.clone();
        header.sender_device = signer.device;
        header.burn_class = expiry.clone();
        header.content_commitment = rtk_crypto::commit(
            &body.franking_key,
            &header.commitment_input().unwrap(),
            &bytes,
        );
        let key = signer.keystore.signing_key(rtk_sdk::DEVICE_KEY);
        let header = rtk_proto::Signed::sign(header, &key.unwrap().unwrap()).unwrap();
        let mut annotation = item.annotation.statement.clone();
        annotation.header_digest = header.digest().unwrap();
        Original {
            author: author.principal,
            header,
            annotation: rtk_proto::Signed::sign(annotation, &pki.broker).unwrap(),
            body: bytes,
        }
    };
    let copy = |original: &Original| {
        let mut compose = Compose::new(
            space,
            thread,
            Payload::External(ExternalPayload {
                source: "ratatoskr:re-share".into(),
                event_id: said.seq.0.to_string(),
                content: rtk_codec::to_vec(original).unwrap(),
                received_at: sharer.endpoint.now(),
            }),
        );
        compose.audience = Audience::Principals([newcomer.principal].into());
        compose.burn = Some(expiry.clone());
        compose.derivative_policy = policy.clone();
        compose
    };
    let taken = async |compose: Compose| {
        let before = broker.log(space).await.len();
        let id = sharer.endpoint.send(compose).await.unwrap();
        let _ = s.wait_accepted(id, WAIT).await;
        common::eventually(&sharer.endpoint, || async {
            broker.log(space).await.len() > before
        })
        .await;
        let log = broker.log(space).await;
        let message = log.last().unwrap().annotation.statement.message_ref();
        received(&newcomer, space, message).await;
        newcomer.endpoint.body(message).await.is_ok()
    };
    let genuine = original(&author);
    assert!(taken(copy(&genuine)).await, "a faithful copy");
    let mut lasting = copy(&genuine);
    lasting.burn = None;
    assert!(!taken(lasting).await, "without the expiry");
    let mut free = copy(&genuine);
    free.derivative_policy = Default::default();
    assert!(!taken(free).await, "without the author's policy");
    // The newcomer knows the author's devices, and this one is not among them.
    assert!(!taken(copy(&original(&stranger))).await, "in another name");
    for client in [a, s, n] {
        client.close().await;
    }
}

/// PRD §8.2: whoever comes in later writes under the thread's own rules too, although nobody shared the
/// announcement and its title stays unknown to them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_writes_under_the_threads_own_rules() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let author = Member::enroll(&pki, 16031, PrincipalKind::Human).await;
    let newcomer = Member::enroll(&pki, 16032, PrincipalKind::Human).await;
    introduce(&author, &newcomer).await;
    let a = BrokerClient::start(author.endpoint.clone(), broker.connector());
    let n = BrokerClient::start(newcomer.endpoint.clone(), broker.connector());
    for client in [&a, &n] {
        client.connected(WAIT).await.unwrap();
    }
    let space = shared_space(&pki, &author).await;
    let kept = RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(1))).unwrap();
    let hour = rtk_types::BurnTrigger::AfterDuration {
        after: DurationMs::from_hours(1),
    };
    let burns = rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new(vec![hour]),
        ..Default::default()
    };
    let create = author.endpoint.create_thread_with_policy(
        space,
        "brief".into(),
        Some(kept),
        Some(burns.clone()),
    );
    let thread = create.await.unwrap();
    common::eventually(&author.endpoint, || async {
        author
            .endpoint
            .thread_announcement(space, thread)
            .await
            .is_ok()
    })
    .await;
    join(&pki, &author, &a, &newcomer, space).await;
    let title = newcomer.endpoint.thread_title(space, thread).await.unwrap();
    assert_ne!(title.as_deref(), Some("brief"));

    let sent = newcomer
        .endpoint
        .send_text(space, thread, "for a while".into());
    let sent = n.wait_accepted(sent.await.unwrap(), WAIT).await.unwrap();
    let log = broker.log(space).await;
    let sent = log
        .iter()
        .find(|item| item.annotation.statement.seq == sent)
        .unwrap();
    let header = &sent.header.statement;
    assert_eq!(header.burn_class.triggers, burns.triggers);
    a.close().await;
    n.close().await;
}

/// PRD §7.3, §8.3: a thread's own retention travels with its title, so what a newcomer writes there
/// is kept no longer than what the others write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_title_brings_the_threads_retention() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let author = Member::enroll(&pki, 16021, PrincipalKind::Human).await;
    let newcomer = Member::enroll(&pki, 16022, PrincipalKind::Human).await;
    introduce(&author, &newcomer).await;
    let a = BrokerClient::start(author.endpoint.clone(), broker.connector());
    let n = BrokerClient::start(newcomer.endpoint.clone(), broker.connector());
    for client in [&a, &n] {
        client.connected(WAIT).await.unwrap();
    }
    let space = shared_space(&pki, &author).await;
    let kept = RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(1))).unwrap();
    let create = author
        .endpoint
        .create_retained_thread(space, "brief".into(), Some(kept));
    let thread = create.await.unwrap();
    common::eventually(&author.endpoint, || async {
        author
            .endpoint
            .thread_announcement(space, thread)
            .await
            .is_ok()
    })
    .await;
    let announcement = author.endpoint.thread_announcement(space, thread).await;
    join(&pki, &author, &a, &newcomer, space).await;
    common::confirm_growth(&author, space).await;

    let to = std::collections::BTreeSet::from([newcomer.principal]);
    let key = RequestId::from_bytes([3; 16]);
    let shared = author
        .endpoint
        .reshare(vec![announcement.unwrap()], to, key, [3; 32])
        .await
        .unwrap()[0];
    a.wait_accepted(shared, WAIT).await.unwrap();
    common::eventually(&newcomer.endpoint, || async {
        let title = newcomer.endpoint.thread_title(space, thread).await.unwrap();
        title.as_deref() == Some("brief")
    })
    .await;
    let target = rtk_sdk::LocatorResolution::Thread { space, thread };
    for maker in [&author.endpoint, &newcomer.endpoint] {
        let link = maker.create_thread_locator(space, thread).await.unwrap();
        assert_eq!(
            author.endpoint.resolve_locator(link.clone()).await.unwrap(),
            target
        );
        assert_eq!(
            newcomer.endpoint.resolve_locator(link).await.unwrap(),
            target
        );
    }
    let next = Member::enroll(&pki, 16023, PrincipalKind::Human).await;
    introduce(&author, &next).await;
    introduce(&newcomer, &next).await;
    let next_client = BrokerClient::start(next.endpoint.clone(), broker.connector());
    next_client.connected(WAIT).await.unwrap();
    join(&pki, &author, &a, &next, space).await;
    common::eventually(&newcomer.endpoint, || async {
        newcomer
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&next.principal)
    })
    .await;
    common::confirm_growth(&newcomer, space).await;
    common::confirm_growth(&author, space).await;
    let link = author
        .endpoint
        .create_thread_locator(space, thread)
        .await
        .unwrap();
    assert_eq!(
        next.endpoint
            .resolve_locator(link.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotVisible
    );
    let copy = newcomer
        .endpoint
        .thread_announcement(space, thread)
        .await
        .unwrap();
    let forwarded = newcomer
        .endpoint
        .reshare(
            vec![copy],
            [next.principal].into(),
            RequestId::from_bytes([4; 16]),
            [4; 32],
        )
        .await
        .unwrap()[0];
    n.wait_accepted(forwarded, WAIT).await.unwrap();
    received(
        &next,
        space,
        newcomer.endpoint.sent_ref(forwarded).await.unwrap(),
    )
    .await;
    assert_eq!(
        next.endpoint
            .thread_title(space, thread)
            .await
            .unwrap()
            .as_deref(),
        Some("brief")
    );
    let artifact = rtk_sdk::parse_locator(&link).unwrap();
    assert_eq!(
        next.endpoint
            .resolve_locator_artifact(artifact)
            .await
            .unwrap(),
        target
    );
    let link = next
        .endpoint
        .create_thread_locator(space, thread)
        .await
        .unwrap();
    assert_eq!(author.endpoint.resolve_locator(link).await.unwrap(), target);

    let mut wrote = Vec::new();
    for (member, client) in [(&author, &a), (&newcomer, &n), (&next, &next_client)] {
        let message = send(member, client, Compose::new(space, thread, text("note"))).await;
        let log = broker.log(space).await;
        let item = log
            .iter()
            .find(|item| item.annotation.statement.seq == message.seq);
        wrote.push(item.unwrap().header.statement.retention_class);
    }
    assert_eq!(wrote[0].ceiling(), kept.ceiling());
    assert_eq!(wrote[1], wrote[0]);
    assert_eq!(wrote[2], wrote[0]);

    let denied = author
        .endpoint
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::Deny)
        .await
        .unwrap();
    a.wait_accepted(denied, WAIT).await.unwrap();
    received(
        &newcomer,
        space,
        author.endpoint.sent_ref(denied).await.unwrap(),
    )
    .await;
    let mut limited = Compose::new(space, thread, text("just the bridge"));
    limited
        .derivative_policy
        .bridge_platforms
        .insert("slack".into());
    let limited = send(&author, &a, limited).await;
    received(&newcomer, space, limited).await;
    let result = newcomer
        .endpoint
        .reshare(
            vec![copy],
            [next.principal].into(),
            RequestId::from_bytes([5; 16]),
            [5; 32],
        )
        .await;
    assert_eq!(
        result.unwrap_err().outcome(),
        Outcome::DeclinedByRecipientPolicy
    );
    let body = author
        .endpoint
        .derivative_widening(space, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    let keys = common::controller_keys(author.principal);
    let signed = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal: author.principal,
            body,
            signed_at: author.endpoint.now(),
        },
        &keys.iter().collect::<Vec<_>>(),
    )
    .unwrap();
    let widened = author
        .endpoint
        .widen_derivative_consent(signed)
        .await
        .unwrap();
    a.wait_accepted(widened, WAIT).await.unwrap();
    received(
        &newcomer,
        space,
        author.endpoint.sent_ref(widened).await.unwrap(),
    )
    .await;
    let refused = newcomer
        .endpoint
        .reshare(
            vec![limited],
            [next.principal].into(),
            RequestId::from_bytes([6; 16]),
            [6; 32],
        )
        .await;
    assert_eq!(
        refused.unwrap_err().outcome(),
        Outcome::DeclinedByRecipientPolicy
    );
    let link = author
        .endpoint
        .create_thread_locator(space, thread)
        .await
        .unwrap();
    newcomer.endpoint.burn_local(copy).await.unwrap();
    assert_eq!(
        newcomer
            .endpoint
            .resolve_locator(link)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotVisible
    );
    next_client.close().await;
    n.close().await;
    a.close().await;
}

async fn shared_space(pki: &common::Pki, creator: &Member) -> SpaceId {
    creator
        .endpoint
        .create_named_space(
            pki.template(SpaceTemplate::Team),
            SpaceKind::Group,
            rtk_sdk::space_management::CreationOptions {
                name: "shared history".into(),
                policy: None,
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                default_burn: None,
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
        .unwrap()
}

/// The author wrote from a phone that is out of the space again. The newcomer knows the author by an
/// older device and hears of the phone only later: until then the copy waits, and nobody is told that
/// it was refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_waits_until_the_authors_device_is_known() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut author = Member::enroll(&pki, 16_501, PrincipalKind::Human).await;
    let sharer = Member::enroll(&pki, 16_502, PrincipalKind::Human).await;
    let newcomer = Member::enroll(&pki, 16_503, PrincipalKind::Human).await;
    for (one, other) in [
        (&author, &sharer),
        (&author, &newcomer),
        (&sharer, &newcomer),
    ] {
        introduce(one, other).await;
    }
    let phone = author.link_device(&pki, 16_504).await;
    introduce(&phone, &sharer).await;
    let connect = async |member: &Member| {
        let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        client
    };
    let (s, n, p) = (
        connect(&sharer).await,
        connect(&newcomer).await,
        connect(&phone).await,
    );
    let space = shared_space(&pki, &sharer).await;
    join(&pki, &sharer, &s, &phone, space).await;
    common::confirm_growth(&sharer, space).await;
    let thread = sharer.endpoint.space_info(space).await.unwrap().main_thread;
    let said = send(&phone, &p, Compose::new(space, thread, text("said"))).await;
    received(&sharer, space, said).await;
    let out = sharer.endpoint.remove_device(space, phone.device).await;
    s.wait_accepted(out.unwrap(), WAIT).await.unwrap();
    join(&pki, &sharer, &s, &newcomer, space).await;
    common::confirm_growth(&sharer, space).await;

    let copy = sharer
        .endpoint
        .reshare(
            vec![said],
            [newcomer.principal].into(),
            RequestId::from_bytes([1; 16]),
            [1; 32],
        )
        .await
        .unwrap()[0];
    s.wait_accepted(copy, WAIT).await.unwrap();
    let copy = sharer.endpoint.sent_ref(copy).await.unwrap();
    received(&newcomer, space, copy).await;
    let shown = async || {
        let history = newcomer.endpoint.history(space).await.unwrap();
        let entry = history.into_iter().find(|entry| entry.message == copy);
        entry.unwrap().status
    };
    assert_eq!(shown().await, rtk_sdk::HistoryStatus::Withheld);
    assert_eq!(newcomer.endpoint.refusal(copy).await.unwrap(), None);
    assert!(newcomer.endpoint.body(copy).await.is_err());

    let known = newcomer.endpoint.record_principal(author.facts.clone());
    known.await.unwrap();
    common::eventually(&newcomer.endpoint, || async {
        newcomer.endpoint.body(copy).await.is_ok()
    })
    .await;
    let body = newcomer.endpoint.body(copy).await.unwrap();
    assert_eq!(body.payload, text("said"));
    let shared = body.shared.unwrap();
    assert_eq!((shared.original, shared.author), (said, author.principal));
    assert!(shared.author_verified);
    for client in [p, n, s] {
        client.close().await;
    }
}
