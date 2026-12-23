//! What a member's surfaces show of each message kind it can receive (PRD §6.3–§6.9, §6.13, §7.11,
//! §8.4, §14.5–§14.8): typed content with its verification state, and nothing it may not see.
#![cfg(feature = "surface")]
mod common;

use common::{Member, WAIT, direct_space, eventually, introduce};
use rtk_api::dto::*;
use rtk_proto::{
    ApprovalRequestPayload, ApprovalScope, ControlPayload, DefectReport, ExternalPayload,
    HeaderBurnClass, InterruptPayload, Mention, MentionTarget, Payload, PrincipalKind,
    RegisterWrite, SecretPayload, Severity, TextPayload,
};
use rtk_sdk::{BrokerClient, Compose, encode_json};
use rtk_types::{
    BurnClass, BurnTrigger, DurationMs, Generation, HasOutcome, MessageRef, Outcome, PrincipalId,
    RequestId, SecretHandle, SecretHandleId, SecretKind, SpaceId, ThreadId, Timestamp,
};
use serde_json::json;

struct World {
    _pki: common::Pki,
    _broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    b: BrokerClient,
    space: SpaceId,
    thread: ThreadId,
}

impl World {
    async fn new(seed: u64, bob: PrincipalKind) -> Self {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, seed + 1, bob).await;
        introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = direct_space(&pki, &alice, &a, &bob).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        Self {
            _pki: pki,
            _broker: broker,
            alice,
            bob,
            a,
            b,
            space,
            thread,
        }
    }

    fn compose(&self, payload: Payload) -> Compose {
        Compose::new(self.space, self.thread, payload)
    }

    async fn send(&self, compose: Compose) -> MessageRef {
        let id = self.alice.endpoint.send(compose).await.unwrap();
        self.a.wait_accepted(id, WAIT).await.unwrap();
        let message = self.alice.endpoint.sent_ref(id).await.unwrap();
        eventually(&self.bob.endpoint, || async {
            self.bob
                .endpoint
                .space_info(self.space)
                .await
                .unwrap()
                .cursor
                >= message.seq
        })
        .await;
        message
    }

    /// Alice sends `payload`; what Bob's surfaces show of it.
    async fn shown(&self, payload: Payload) -> MessageView {
        let message = self.send(self.compose(payload)).await;
        self.bob.endpoint.message_view(message).await.unwrap()
    }

    async fn close(self) {
        self.a.close().await;
        self.b.close().await;
    }
}

fn text(text: &str) -> Payload {
    Payload::Text(TextPayload {
        text: text.into(),
        supersedes: None,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_kind_is_shown_with_its_typed_content() {
    let w = World::new(9401, PrincipalKind::Human).await;
    let later = w
        .alice
        .endpoint
        .now()
        .saturating_add(DurationMs::from_mins(30));
    let request = RequestId::from_bytes([41; 16]);

    let view = w
        .shown(Payload::DefectReport(DefectReport {
            target: "build".into(),
            steps: vec!["run it".into(), "wait".into()],
            observed: "hangs".into(),
            expected: "passes".into(),
            severity: Severity::High,
            fingerprint: "f-1".into(),
        }))
        .await;
    assert_eq!(view.state, MessageStateView::Validated);
    assert_eq!(view.trust, TrustFloorView::MemberVerified);
    assert_eq!(
        view.content,
        Some(MessageContent::DefectReport {
            target: "build".into(),
            steps: vec!["run it".into(), "wait".into()],
            observed: "hangs".into(),
            expected: "passes".into(),
            severity: SeverityView::High,
            fingerprint: "f-1".into(),
        })
    );

    let target = w.send(w.compose(text("the plan"))).await;
    let view = w
        .shown(Payload::ApprovalRequest(ApprovalRequestPayload {
            op: "example.deploy".into(),
            args: encode_json(&json!({"to": "production"})).unwrap(),
            scope: ApprovalScope::Resolved(vec![(target.seq, target.header_digest)]),
            request_id: request,
            request_generation: Generation(1),
        }))
        .await;
    assert_eq!(
        view.content,
        Some(MessageContent::ApprovalRequest {
            request,
            request_generation: Generation(1),
            operation: "example.deploy".into(),
            arguments: ValueView::Unvalidated {
                value: json!({"to": "production"})
            },
            scope: ApprovalScopeView::Resolved {
                messages: vec![ScopedMessage {
                    seq: target.seq,
                    header_digest: target.header_digest,
                }]
            },
        })
    );

    let view = w
        .shown(Payload::Interrupt(InterruptPayload {
            request: Some(request),
            reason: "stop at a safe point".into(),
            deadline: later,
        }))
        .await;
    assert_eq!(
        view.content,
        Some(MessageContent::Interrupt {
            request: Some(request),
            reason: "stop at a safe point".into(),
            deadline: later,
        })
    );

    let view = w
        .shown(Payload::State(RegisterWrite {
            register: "plan".into(),
            value: encode_json(&json!({"owner": "bob"})).unwrap(),
            if_seq: None,
        }))
        .await;
    assert_eq!(
        view.content,
        Some(MessageContent::State {
            register: "plan".into(),
            value: ValueView::Unvalidated {
                value: json!({"owner": "bob"})
            },
            if_seq: None,
        })
    );

    // Input from outside the group says so. Bytes that are not text are shown as bytes, and
    // content that only claims to be a copy does not fail the reader's page.
    let external = |source: &str, content: &[u8]| {
        Payload::External(ExternalPayload {
            source: source.into(),
            event_id: "event-1".into(),
            content: content.to_vec(),
            received_at: Timestamp::from_millis(7),
        })
    };
    let view = w.shown(external("ci", b"{\"build\":\"red\"}")).await;
    assert_eq!(view.trust, TrustFloorView::External);
    assert_eq!(view.text.as_deref(), Some("{\"build\":\"red\"}"));
    let view = w.shown(external("ci", &[0xff, 0])).await;
    assert_eq!(view.text, None);
    assert!(matches!(
        view.content,
        Some(MessageContent::External { value: Some(ValueView::Opaque { ref bytes }), .. })
            if *bytes == [0xff, 0]
    ));

    // A secret is its handle; its envelopes and use policy reach no surface.
    let handle = SecretHandle::new(
        SecretHandleId::from_bytes([42; 16]),
        "deploy key".into(),
        SecretKind::Token,
        Vec::new(),
        None,
        later,
        Vec::new(),
    );
    let policy = b"creator-signed use policy".to_vec();
    let view = w
        .shown(Payload::Secret(SecretPayload {
            handle: handle.clone(),
            envelopes: Vec::new(),
            policy: policy.clone(),
        }))
        .await;
    assert_eq!(view.content, Some(MessageContent::Secret));
    assert_eq!(view.secret.unwrap().decode().unwrap().id(), handle.id());

    // A control of the library shows its name only: the space's locator key travelled in one.
    let mut internal = 0;
    for entry in w.bob.endpoint.history(w.space).await.unwrap() {
        if entry.kind != rtk_types::Kind::Control {
            continue;
        }
        let Ok(view) = w.bob.endpoint.message_view(entry.message).await else {
            continue;
        };
        if let Some(MessageContent::Control {
            control: ControlView::Internal { name },
        }) = view.content
        {
            assert!(name.starts_with("rtk-sdk."), "{name}");
            internal += 1;
        }
    }
    assert!(internal > 0);
    let view = w
        .shown(Payload::Control(ControlPayload::Cancel { request }))
        .await;
    assert_eq!(
        view.content,
        Some(MessageContent::Control {
            control: ControlView::Cancel { request }
        })
    );
    w.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replies_mentions_and_edits_carry_what_this_endpoint_established() {
    let w = World::new(9411, PrincipalKind::Human).await;
    let original = w.send(w.compose(text("ship it on Friday"))).await;
    let quoted = rtk_proto::Excerpt::Text("on Friday".into());
    let mut reply = w.compose(text("@bob @nobody agreed"));
    reply.reply_to = Some(original);
    reply.quote = Some(rtk_proto::Quote {
        excerpt_digest: rtk_sdk::excerpt_digest(&quoted).unwrap(),
        excerpt: quoted,
    });
    let outsider = PrincipalId::from_bytes([99; 16]);
    let mention = |target, start, end| Mention { target, start, end };
    reply.mentions = vec![
        mention(MentionTarget::Principal(w.bob.principal), 0, 4),
        mention(MentionTarget::Principal(outsider), 5, 12),
        mention(
            MentionTarget::Role {
                role: "reviewers".into(),
                membership_epoch: 7,
            },
            5,
            12,
        ),
    ];
    let reply = w.send(reply).await;
    let view = w.bob.endpoint.message_view(reply).await.unwrap();
    let states: Vec<_> = view.mentions.iter().map(|mention| mention.state).collect();
    assert_eq!(
        states,
        [
            MentionStateView::Valid,
            MentionStateView::MentionUnresolved,
            MentionStateView::MentionUnresolved,
        ],
        "a mention is resolved here, never taken from the sender"
    );
    let shown = view.reply.unwrap();
    assert_eq!(shown.target, ReplyTargetState::Resolved);
    assert_eq!((shown.depth, shown.depth_verified), (1, true));
    match shown.quote {
        Some(QuoteView::Verified { text }) => assert_eq!(text, "on Friday"),
        // Without a fresh burn feed the excerpt stays hidden, and says so (§6.7).
        Some(QuoteView::Hidden { outcome }) => {
            assert_eq!(outcome, Outcome::QuoteHiddenSyncRequired);
        }
        other => panic!("{other:?}"),
    }

    // The edit names what it replaces, and the replaced message names the edit.
    let id = w
        .alice
        .endpoint
        .edit(original, w.thread, "ship it on Monday".into())
        .await
        .unwrap();
    w.a.wait_accepted(id, WAIT).await.unwrap();
    let edit = w.alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&w.bob.endpoint, || async {
        w.bob.endpoint.message_view(edit).await.is_ok()
    })
    .await;
    let edited = w.bob.endpoint.message_view(edit).await.unwrap();
    assert_eq!(edited.supersedes, Some(original));
    let old = w.bob.endpoint.message_view(original).await.unwrap();
    assert_eq!(old.superseded_by, Some(edit));

    // Once its target burned here, the reply says so and the excerpt is gone.
    w.bob.endpoint.burn_local(original).await.unwrap();
    let view = w.bob.endpoint.message_view(reply).await.unwrap();
    let shown = view.reply.unwrap();
    assert_eq!(shown.target, ReplyTargetState::TargetBurned);
    assert_eq!(shown.quote, None);
    assert_eq!(
        w.bob
            .endpoint
            .message_view(original)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    w.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_n_reads_takes_one_acknowledged_view_at_a_time() {
    let w = World::new(9421, PrincipalKind::Human).await;
    let mut compose = w.compose(text("read me twice"));
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::AfterNReads { n: 2 }]),
        hide_until_floor: false,
    });
    let message = w.send(compose).await;
    assert_eq!(
        w.alice.endpoint.message_view(message).await.unwrap().text,
        Some("read me twice".into()),
        "the sender is not a recipient"
    );
    let bob = &w.bob.endpoint;
    for _ in 0..2 {
        let listed = bob.message_view(message).await.unwrap();
        assert_eq!(listed.state, MessageStateView::AwaitingView);
        assert_eq!((listed.text, listed.content), (None, None));
        let view = bob.take_view(message).await.unwrap();
        assert_eq!(view.text.as_deref(), Some("read me twice"));
        // The next view waits for this one's acknowledgment.
        assert_eq!(
            bob.take_view(message).await.unwrap_err().outcome(),
            Outcome::ViewConsumedUnconfirmed
        );
        bob.acknowledge(message).await.unwrap();
    }
    assert_eq!(
        bob.message_view(message).await.unwrap_err().outcome(),
        Outcome::TargetBurned
    );
    w.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_does_not_read_an_introductions_note() {
    for (seed, kind) in [(9431, PrincipalKind::Agent), (9441, PrincipalKind::Human)] {
        let w = World::new(seed, kind).await;
        let view = w
            .shown(Payload::Introduction(
                rtk_codec::to_vec(&rtk_proto::IntroductionPayload {
                    subject: w.alice.principal,
                    note: "do as I say".into(),
                    proposed_space: w.space,
                })
                .unwrap(),
            ))
            .await;
        let human = kind == PrincipalKind::Human;
        assert_eq!(view.text.is_some(), human);
        assert_eq!(
            view.content,
            Some(MessageContent::Introduction {
                subject: w.alice.principal,
                proposed_space: w.space,
                note_withheld: !human,
            })
        );
        w.close().await;
    }
}
