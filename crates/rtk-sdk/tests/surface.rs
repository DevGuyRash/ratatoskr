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

    /// Move both into a team space that Bob makes and Alice joins, or the other way round.
    async fn move_into_team(&mut self, bob_creates: bool) {
        let (creator, client, other) = if bob_creates {
            (&self.bob, &self.b, &self.alice)
        } else {
            (&self.alice, &self.a, &self.bob)
        };
        let space = creator
            .endpoint
            .create_space(
                self._pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        common::join(&self._pki, creator, client, other, space).await;
        self.thread = creator
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .main_thread;
        self.space = space;
    }

    /// Give Alice `more` rights in the team space she made.
    async fn alice_may(&self, more: &[&str]) {
        let alice = &self.alice;
        let mut rights = alice
            .endpoint
            .authority_view(self.space, alice.principal)
            .await
            .unwrap()
            .rights;
        rights.extend(
            more.iter()
                .map(|right| rtk_policy::Right::new(*right).unwrap()),
        );
        let rules = rtk_sdk::AuthorityRules {
            rights: Some(rights),
            ..Default::default()
        };
        let id = alice
            .endpoint
            .publish_authority(self.space, alice.principal, rules)
            .await
            .unwrap();
        self.a.wait_accepted(id, WAIT).await.unwrap();
    }

    fn compose(&self, payload: Payload) -> Compose {
        Compose::new(self.space, self.thread, payload)
    }

    async fn send(&self, compose: Compose) -> MessageRef {
        let kind = compose.payload.kind();
        let refused = |error: rtk_sdk::SdkError| -> ! { panic!("{kind:?} is not sent: {error:?}") };
        let id = self
            .alice
            .endpoint
            .send(compose)
            .await
            .unwrap_or_else(|error| refused(error));
        self.a
            .wait_accepted(id, WAIT)
            .await
            .unwrap_or_else(|error| refused(error));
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
            check: ApprovalRequestCheck::RequestNotHeld,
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
            authority: None,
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
    // This build acts on no bare cancel, so it is not shown as one.
    let view = w
        .shown(Payload::Control(ControlPayload::Cancel { request }))
        .await;
    assert_eq!(view.content, Some(MessageContent::Unverified));
    w.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupt_is_shown_with_its_reason_and_deadline() {
    let mut w = World::new(9531, PrincipalKind::Human).await;
    w.move_into_team(false).await;
    w.alice_may(&["interrupt"]).await;
    let deadline = w
        .alice
        .endpoint
        .now()
        .saturating_add(DurationMs::from_mins(5));
    let mut interrupt = w.compose(Payload::Interrupt(InterruptPayload {
        request: None,
        reason: "stop at a safe point".into(),
        deadline,
    }));
    interrupt.audience = rtk_proto::Audience::Principals([w.bob.principal].into());
    interrupt.wake = rtk_types::WakeLevel::Interrupt;
    interrupt.wake_targets.insert(w.bob.principal);
    let interrupt = w.send(interrupt).await;
    let view = w.bob.endpoint.message_view(interrupt).await.unwrap();
    assert_eq!(
        view.content,
        Some(MessageContent::Interrupt {
            request: None,
            reason: "stop at a safe point".into(),
            deadline,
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
    ];
    let reply = w.send(reply).await;
    let view = w.bob.endpoint.message_view(reply).await.unwrap();
    let rendered = json!(view.mentions);
    assert_eq!(rendered[0]["org"], json!(w._pki.org));
    assert!(rendered[1].get("org").is_none());
    let sent = w.alice.endpoint.message_view(reply).await.unwrap();
    assert_eq!(json!(sent.mentions)[0]["org"], json!(w._pki.org));
    let states: Vec<_> = view.mentions.iter().map(|mention| mention.state).collect();
    assert_eq!(
        states,
        [MentionStateView::Valid, MentionStateView::MentionUnresolved,],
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
    let proof = bob.view_tombstone(message).await.unwrap().unwrap();
    assert_eq!(proof.tombstone.message_ref().unwrap(), message);
    assert_eq!(proof.annotation.statement.message_ref(), message);
    assert_eq!(
        proof.deletion.statement.kind(),
        rtk_proto::ReceiptKind::Burned
    );
    assert!(
        w.alice
            .endpoint
            .view_tombstone(message)
            .await
            .unwrap()
            .is_none()
    );
    let receipts = bob.signed_receipts(message).await.unwrap();
    let attempts: Vec<_> = receipts
        .iter()
        .filter(|r| r.statement.kind() == rtk_proto::ReceiptKind::DispatchAttempted)
        .collect();
    assert_eq!(attempts.len(), 2);
    assert!(
        attempts
            .iter()
            .all(|attempt| attempt.statement.tier() == Some(rtk_types::WakeTier::A))
    );
    assert_ne!(attempts[0], attempts[1]);
    let rtk_proto::BurnAuthorization::PerPrincipal { view_claims } =
        proof.tombstone.burn_authorization
    else {
        panic!("local views")
    };
    assert_eq!(view_claims.len(), 2);
    for attempt in &attempts {
        assert!(view_claims.contains(&rtk_retention::integrity::receipt_digest(attempt).unwrap()));
    }
    let key = rtk_crypto::KeyStore::signing_key(&*w.bob.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    for attempt in attempts {
        assert_eq!(
            attempt.verify(&key.verifying_key()).unwrap().subject(),
            &rtk_proto::ReceiptSubject::Message(message)
        );
    }
    w.close().await;
}

/// Alice's device signs `statement` as an approval, whatever it says.
async fn signed_by_alice(w: &World, statement: rtk_proto::Approval) -> Payload {
    let key = rtk_crypto::KeyStore::signing_key(&*w.alice.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    Payload::Approval(rtk_proto::Signed::sign(statement, &key).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_is_shown_only_when_its_author_signed_it_for_this_space() {
    let w = World::new(9451, PrincipalKind::Human).await;
    let request = RequestId::from_bytes([43; 16]);
    let now = w.alice.endpoint.now();
    let approval = rtk_proto::Approval {
        space_id: w.space,
        policy_generation: Generation(1),
        op_id: "example.deploy".into(),
        op_digest: [1; 32],
        args_digest: [2; 32],
        scope_digest: [3; 32],
        request_id: request,
        request_generation: Generation(1),
        approver_principal: w.alice.principal,
        decision: rtk_proto::ApprovalDecision::Approve,
        not_before: now,
        expiry: now.saturating_add(DurationMs::from_mins(5)),
    };
    let genuine = w.shown(signed_by_alice(&w, approval.clone()).await).await;
    assert!(matches!(
        genuine.content,
        Some(MessageContent::Approval { approver, decision: ApprovalDecisionView::Approve, .. })
            if approver == w.alice.principal
    ));
    let elsewhere = rtk_proto::Approval {
        space_id: SpaceId::from_bytes([44; 16]),
        ..approval.clone()
    };
    let for_bob = rtk_proto::Approval {
        approver_principal: w.bob.principal,
        ..approval.clone()
    };
    let stranger = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(45),
        rtk_crypto::KeyClass::Device,
    );
    for forged in [
        signed_by_alice(&w, for_bob).await,
        signed_by_alice(&w, elsewhere).await,
        Payload::Approval(rtk_proto::Signed::sign(approval, &stranger).unwrap()),
    ] {
        let view = w.shown(forged).await;
        assert_eq!(view.content, Some(MessageContent::Unverified));
        assert_eq!(view.author, w.alice.principal);
    }
    w.close().await;
}

/// PRD §4.5: whoever signs a rotation names the key it is signed with, so only the device set
/// says whether the device ever had that key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_key_rotation_is_shown_only_when_the_device_set_holds_it() {
    let w = World::new(9491, PrincipalKind::Human).await;
    let key = |seed| {
        rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_u64(seed),
            rtk_crypto::KeyClass::Device,
        )
    };
    let notice = |old: &rtk_crypto::SigningKey| {
        let rotation = rtk_identity::DeviceKeyRotation::sign(
            w.alice.principal,
            w.alice.device,
            old,
            &key(47),
            w.alice.endpoint.now(),
        )
        .unwrap();
        Payload::Control(ControlPayload::Domain {
            name: rtk_sdk::DEVICE_ROTATION_CONTROL.into(),
            body: rtk_codec::to_vec(&rtk_sdk::DeviceRotationNotice {
                principal: w.alice.principal,
                rotation,
            })
            .unwrap(),
        })
    };
    let invented = w.shown(notice(&key(46))).await;
    assert_eq!(invented.content, Some(MessageContent::Unverified));
    assert_eq!(invented.text, None);
    let own = rtk_crypto::KeyStore::signing_key(&*w.alice.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let genuine = w.shown(notice(&own)).await;
    assert!(matches!(
        genuine.content,
        Some(MessageContent::Control {
            control: ControlView::Internal { .. }
        })
    ));
    assert!(genuine.text.is_some());
    w.close().await;
}

/// PRD §14.5: an alarm is what it was when it was sequenced. A right its author gets or loses
/// later neither makes nor unmakes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_alarm_is_shown_by_what_it_did_and_not_by_rights_that_changed_since() {
    let mut w = World::new(9501, PrincipalKind::Human).await;
    w.move_into_team(true).await;
    let mut rights = w
        .bob
        .endpoint
        .authority_view(w.space, w.alice.principal)
        .await
        .unwrap()
        .rights;
    let andon = rtk_policy::Right::new("andon").unwrap();
    let may_stop = async |rights: std::collections::BTreeSet<rtk_policy::Right>| {
        let rules = rtk_sdk::AuthorityRules {
            rights: Some(rights),
            ..Default::default()
        };
        let id = w
            .bob
            .endpoint
            .publish_authority(w.space, w.alice.principal, rules)
            .await
            .unwrap();
        let seq = w.b.wait_accepted(id, WAIT).await.unwrap();
        eventually(&w.alice.endpoint, || async {
            w.alice.endpoint.space_info(w.space).await.unwrap().cursor >= seq
        })
        .await;
    };
    let stop = || {
        Payload::Control(ControlPayload::Domain {
            name: "rtk-sdk.andon/2".into(),
            body: rtk_codec::to_vec(&(
                rtk_sdk::AndonScope::Space,
                rtk_proto::AndonControl::StopExecution,
                true,
            ))
            .unwrap(),
        })
    };
    let raised = Some(MessageContent::Control {
        control: ControlView::Andon {
            scope: rtk_api::dto::AndonScope::Space,
            control: rtk_proto::AndonControl::StopExecution,
            raised: true,
        },
    });
    rights.remove(&andon);
    may_stop(rights.clone()).await;
    let ignored = w.shown(stop()).await;
    assert_eq!(ignored.content, Some(MessageContent::Unverified));
    rights.insert(andon.clone());
    may_stop(rights.clone()).await;
    let view = async |message| w.bob.endpoint.message_view(message).await.unwrap().content;
    assert_eq!(
        view(ignored.message).await,
        Some(MessageContent::Unverified)
    );
    let applied = w.shown(stop()).await;
    assert_eq!(applied.content, raised);
    rights.remove(&andon);
    may_stop(rights).await;
    assert_eq!(view(applied.message).await, raised);
    w.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_request_says_whether_it_asks_for_the_request_it_names() {
    let w = World::new(9461, PrincipalKind::Human).await;
    let capability = w
        .alice
        .endpoint
        .request_capability(w.space, "send".into(), DurationMs::from_mins(5))
        .await
        .unwrap();
    let args = encode_json(&json!({"to": "staging"})).unwrap();
    let (id, request) = w
        .alice
        .endpoint
        .request(rtk_sdk::RequestSpec {
            space: w.space,
            thread: w.thread,
            op: "send".into(),
            args,
            capability,
            deadline: w
                .alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_mins(5)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: rtk_types::WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    w.a.wait_accepted(id, WAIT).await.unwrap();
    let asked = w
        .alice
        .endpoint
        .approval_request(w.space, request)
        .await
        .unwrap();
    let ask = |args: Vec<u8>| {
        Payload::ApprovalRequest(ApprovalRequestPayload {
            op: asked.op.clone(),
            args,
            scope: asked.scope.clone(),
            request_id: request,
            request_generation: asked.request_generation,
        })
    };
    let other = encode_json(&json!({"to": "production"})).unwrap();
    for (args, expected) in [
        (asked.args.clone(), ApprovalRequestCheck::MatchesRequest),
        (other, ApprovalRequestCheck::DiffersFromRequest),
    ] {
        let view = w.shown(ask(args)).await;
        assert!(matches!(
            view.content,
            Some(MessageContent::ApprovalRequest { check, .. }) if check == expected
        ));
    }
    w.close().await;
}

/// PRD §17.6, §6.9: no request message stands behind the approval of a bridge. What is asked is
/// checked against its own arguments, so a genuine one does not look doubtful.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_request_for_a_bridge_is_checked_against_its_own_arguments() {
    let w = World::new(9511, PrincipalKind::Human).await;
    let attachment = rtk_sdk::BridgeAttachment {
        registration: rtk_types::RegistrationId::from_bytes([5; 16]),
        bridge: PrincipalId::from_bytes([6; 16]),
        attacher: w.alice.principal,
        platform: "slack".into(),
        mode: rtk_proto::BridgeMode::Mirror,
        operator: "Acme Bridges".into(),
        infrastructure: "Acme Cloud".into(),
        stance: rtk_types::E3Stance::AtLeastOnce,
        reach_bound: 1000,
        expires: w
            .alice
            .endpoint
            .now()
            .saturating_add(DurationMs::from_days(30)),
    };
    let somebody_elses = rtk_sdk::BridgeAttachment {
        attacher: w.bob.principal,
        ..attachment.clone()
    };
    for (attachment, reach_bound, expected) in [
        (&attachment, 1000, ApprovalRequestCheck::MatchesRequest),
        (
            &attachment,
            u64::MAX,
            ApprovalRequestCheck::DiffersFromRequest,
        ),
        (
            &somebody_elses,
            1000,
            ApprovalRequestCheck::DiffersFromRequest,
        ),
    ] {
        let mut asked = w
            .alice
            .endpoint
            .bridge_attach_request(w.space, attachment)
            .await
            .unwrap();
        if let ApprovalScope::Standing { reach_bound: r, .. } = &mut asked.scope {
            *r = reach_bound;
        }
        let view = w
            .shown(Payload::ApprovalRequest(ApprovalRequestPayload {
                op: asked.op,
                args: asked.args,
                scope: asked.scope,
                request_id: asked.request,
                request_generation: asked.request_generation,
            }))
            .await;
        assert!(
            matches!(
                view.content,
                Some(MessageContent::ApprovalRequest { check, .. }) if check == expected
            ),
            "{:?}",
            view.content
        );
    }
    w.close().await;
}

/// PRD §8.4: only a read takes a counted view, so a list of notices leaves such a notice out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_notice_whose_views_are_counted_is_not_listed_with_its_text() {
    let w = World::new(9521, PrincipalKind::Human).await;
    let mut listed = Vec::new();
    for burn in [None, Some(BurnTrigger::ViewOnce)] {
        let mut compose = w.compose(Payload::Notice(rtk_proto::NoticePayload {
            safety: false,
            text: "the build is red".into(),
            scope: "space".into(),
            expiry: w
                .alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_mins(30)),
            supersedes: None,
        }));
        compose.burn = burn.map(|trigger| HeaderBurnClass {
            triggers: BurnClass::new([trigger]),
            hide_until_floor: false,
        });
        let message = w.send(compose).await;
        listed.push(
            w.bob
                .endpoint
                .notices(w.space)
                .await
                .unwrap()
                .iter()
                .any(|notice| notice.message == message),
        );
    }
    assert_eq!(listed, [true, false]);
    w.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_or_a_cancellation_of_someone_elses_message_names_nothing() {
    let w = World::new(9471, PrincipalKind::Human).await;
    let id = w
        .bob
        .endpoint
        .send_text(w.space, w.thread, "meet at noon".into())
        .await
        .unwrap();
    w.b.wait_accepted(id, WAIT).await.unwrap();
    let bobs = w.bob.endpoint.sent_ref(id).await.unwrap();
    eventually(&w.alice.endpoint, || async {
        w.alice.endpoint.message_view(bobs).await.is_ok()
    })
    .await;
    let view = w
        .shown(Payload::Text(TextPayload {
            text: "meet at midnight".into(),
            supersedes: Some(bobs),
        }))
        .await;
    assert_eq!(view.supersedes, None);
    let original = w.bob.endpoint.message_view(bobs).await.unwrap();
    assert_eq!(original.superseded_by, None);
    // A notice that names a message that is no notice cancels nothing.
    let view = w
        .shown(Payload::Notice(rtk_proto::NoticePayload {
            safety: false,
            text: String::new(),
            scope: "space".into(),
            expiry: Timestamp::from_millis(1),
            supersedes: Some(bobs),
        }))
        .await;
    assert_eq!(view.content, Some(MessageContent::Unverified));
    w.close().await;
}

/// PRD §8.4: a copy of a message whose views are counted would be the copier's own message and
/// readable without end, so only the device that wrote it may copy it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_with_counted_views_is_not_forked_by_its_reader() {
    let mut w = World::new(9481, PrincipalKind::Human).await;
    w.move_into_team(false).await;
    w.alice_may(&["project", "declassify"]).await;
    let id = w
        .bob
        .endpoint
        .publish_derivative_consent(w.space, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    w.b.wait_accepted(id, WAIT).await.unwrap();
    let mut sent = Vec::new();
    for burn in [None, Some(BurnTrigger::ViewOnce)] {
        let mut compose = w.compose(text("copy me if you may"));
        compose.derivative_policy.project = rtk_proto::DerivativeValue::Allow;
        compose.derivative_policy.cross_post = rtk_proto::DerivativeValue::Allow;
        compose.burn = burn.map(|trigger| HeaderBurnClass {
            triggers: BurnClass::new([trigger]),
            hide_until_floor: false,
        });
        let id = w.bob.endpoint.send(compose).await.unwrap();
        w.b.wait_accepted(id, WAIT).await.unwrap();
        let message = w.bob.endpoint.sent_ref(id).await.unwrap();
        eventually(&w.alice.endpoint, || async {
            w.alice.endpoint.message_view(message).await.is_ok()
        })
        .await;
        sent.push(message);
    }
    let fork = async |source| {
        w.alice
            .endpoint
            .fork_space(
                vec![source],
                w._pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::space_management::CreationOptions {
                    name: "copy".into(),
                    policy: None,
                    confidentiality: rtk_types::Confidentiality::Sealed,
                    discoverability: rtk_types::Discoverability::Private,
                    default_burn: None,
                    retention: None,
                    group: rtk_mls::GroupPolicy::default(),
                    witness_k: None,
                    kt_max_staleness: None,
                    verified_within: None,
                },
                false,
            )
            .await
    };
    fork(sent[0]).await.expect("an ordinary message is forked");
    assert_eq!(
        fork(sent[1]).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    w.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_never_shows_an_introductions_note() {
    let w = World::new(9441, PrincipalKind::Human).await;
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
    assert_eq!(view.text, None);
    assert_eq!(
        view.content,
        Some(MessageContent::Introduction {
            subject: w.alice.principal,
            proposed_space: w.space,
            note_withheld: true,
        })
    );
    w.close().await;
}
