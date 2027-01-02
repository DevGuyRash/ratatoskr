//! What members do in a conversation besides sending into it (PRD §6.7–§6.13, §11.2, §14.7),
//! between two daemons on one broker, each driven through its local API alone.
#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod governance;

use api::{Api, completed};
use rtk_api::{dto::*, ops};
use rtk_types::{
    DurationMs, Generation, MessageRef, Outcome, PrincipalId, RequestId, SpaceId, ThreadId,
    WakeLevel,
};
use std::time::Duration;

/// The value `probe` yields once it yields one, within the fixture's wait.
async fn eventually<T>(mut probe: impl AsyncFnMut() -> Option<T>) -> T {
    tokio::time::timeout(governance::WAIT, async {
        loop {
            if let Some(value) = probe().await {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("condition reached")
}

struct Pair {
    fixture: governance::Fixture,
    alice: Api,
    bob: Api,
    space: SpaceId,
    main: ThreadId,
}

fn page(space: SpaceId) -> PageRequest {
    PageRequest {
        space: Some(space),
        cursor: None,
        limit: 64,
    }
}

fn outcome<T: std::fmt::Debug>(response: Response<T>) -> Outcome {
    match response.reply {
        Reply::Reported { outcome, .. } => outcome,
        reply => panic!("expected a reported outcome: {reply:?}"),
    }
}

impl Pair {
    async fn new() -> Self {
        let fixture = governance::Fixture::with_members(2).await;
        let alice = Api::start(fixture.dirs[0].path(), fixture.members[0].clone()).await;
        let bob = Api::start(fixture.dirs[1].path(), fixture.members[1].clone()).await;
        let space = fixture.space;
        let main = completed(alice.call::<ops::ThreadList>(&page(space)).await).items[0].thread;
        Self {
            fixture,
            alice,
            bob,
            space,
            main,
        }
    }

    fn principal(&self, member: usize) -> PrincipalId {
        self.fixture.members[member].principal()
    }

    fn message(&self, thread: ThreadId, text: &str) -> MessageSendRequest {
        MessageSendRequest {
            space: self.space,
            thread: Some(thread),
            text: text.into(),
            // Every message of these tests has its own text.
            idempotency_key: RequestId::from_bytes(
                rtk_crypto::sha256(text.as_bytes())[..16]
                    .try_into()
                    .unwrap(),
            ),
            reply_to: None,
            automatic: None,
            quote: None,
            mentions: Vec::new(),
            role_mentions: Vec::new(),
            audience: Vec::new(),
            refs: Vec::new(),
            attachments: Vec::new(),
            wake: WakeLevel::None,
            wake_targets: Vec::new(),
            retention: None,
            burn: None,
            derivative_policy: None,
        }
    }

    /// Send as Alice and wait until both daemons hold the message. One that asks to wake somebody
    /// is answered with what came of it.
    async fn send(&self, message: &MessageSendRequest) -> MessageRef {
        let reply = self.alice.call::<ops::MessageSend>(message).await;
        if message.wake == WakeLevel::None {
            assert!(matches!(
                reply.reply,
                Reply::Completed { .. }
                    | Reply::Reported {
                        outcome: Outcome::DurablyQueued,
                        ..
                    }
            ));
        } else {
            let rtk_api::dto::MessageSendResult::Accepted(sent) = completed(reply) else {
                panic!("a sequenced message is needed to report on its wake");
            };
            assert_eq!(sent.requested, message.wake);
        }
        let found = self.held(&self.alice, &message.text).await;
        assert_eq!(self.held(&self.bob, &message.text).await, found);
        found
    }

    async fn held(&self, member: &Api, text: &str) -> MessageRef {
        let search = SearchRequest {
            space: Some(self.space),
            query: text.into(),
            page: page(self.space),
        };
        eventually(async || {
            completed(member.call::<ops::MessageSearch>(&search).await)
                .items
                .into_iter()
                .find(|item| item.text.as_deref() == Some(text))
                .map(|item| item.message)
        })
        .await
    }

    async fn role(&self, version: u64, role: &str, rights: &[&str], holders: Vec<PrincipalId>) {
        let write = RoleWriteRequest {
            space: self.space,
            role: role.into(),
            if_generation: Generation(version),
            rights: rights
                .iter()
                .map(|right| rtk_policy::Right::new(*right).unwrap())
                .collect(),
            constraints: Vec::new(),
            holders,
            parents: Vec::new(),
            expires: None,
            reason: "who does what".into(),
            stop: Vec::new(),
        };
        let queued = if version == 0 {
            outcome(self.alice.call::<ops::RoleCreate>(&write).await)
        } else {
            outcome(self.alice.call::<ops::RoleEdit>(&write).await)
        };
        assert_eq!(queued, Outcome::DurablyQueued);
        let read = RoleRequest {
            space: self.space,
            role: role.into(),
        };
        for member in [&self.alice, &self.bob] {
            eventually(
                async || match member.call::<ops::RoleGet>(&read).await.reply {
                    Reply::Completed { result } => (result.version.0 == version + 1).then_some(()),
                    Reply::Reported { .. } => None,
                },
            )
            .await;
        }
    }

    async fn results(&self, message: MessageRef) -> Vec<MentionReport> {
        completed(
            self.alice
                .call::<ops::MentionResults>(&MessageRequest { message })
                .await,
        )
    }

    async fn mentioned(&self, message: MessageRef) -> bool {
        completed(
            self.bob
                .call::<ops::Inbox>(&InboxRequest {
                    page: page(self.space),
                    wait: DurationMs::ZERO,
                    mentioned: true,
                    replied_to: false,
                })
                .await,
        )
        .messages
        .iter()
        .any(|item| item.message == message)
    }
}

fn mention(role: &str, text: &str) -> RoleMention {
    let name = if role.starts_with('@') {
        role.to_owned()
    } else {
        format!("@{role}")
    };
    let start = text.find(&name).unwrap();
    RoleMention {
        multicast: false,
        role: role.into(),
        start: start as u32,
        end: (start + name.len()) as u32,
    }
}

/// Nobody waits at each message for a server the daemon knows to be away. The message is saved and
/// goes out later. The two seconds are what a send waits for the answer of one that is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_does_not_wait_for_a_server_that_is_away() {
    let p = Pair::new().await;
    let message = p.message(p.main, "written on the train");
    let sender = p.fixture.members[0].clone();
    p.fixture.broker.shutdown().await;
    eventually(async || {
        let status = sender.broker_status().await.unwrap();
        (!status.in_session()).then_some(())
    })
    .await;
    let begun = std::time::Instant::now();
    let reply = p.alice.call::<ops::MessageSend>(&message).await.reply;
    assert!(matches!(reply, Reply::Reported {
        outcome: Outcome::DurablyQueued,
        result: Some(MessageSendResult::Queued { idempotency_key }),
        ..
    } if idempotency_key == message.idempotency_key));
    assert!(begun.elapsed() < Duration::from_secs(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_request_keeps_its_receipt_after_membership_changes() {
    let p = Pair::new().await;
    p.role(0, "reviewers", &[], vec![p.principal(1)]).await;
    let mut input = RequestSubmitRequest {
        budget_claim: None,
        role: Some(RoleAddress {
            name: "reviewers".into(),
            multicast: false,
        }),
        targets: vec![],
        space: p.space,
        thread: p.main,
        independently_reproducible_evidence: false,
        request: RequestId::from_bytes([71; 16]),
        operation: "send".into(),
        args: serde_json::json!({"text":"review"}),
        capability_ref: None,
        parent_request: None,
        deadline: p.fixture.members[0]
            .endpoint()
            .now()
            .saturating_add(DurationMs::from_mins(5)),
        wake: WakeLevel::Normal,
        idempotency_key: RequestId::from_bytes([72; 16]),
    };
    let sent = completed(p.alice.call::<ops::RequestSubmit>(&input).await);
    assert_eq!(sent.wake.as_ref().unwrap().granted, WakeLevel::Normal);
    p.role(1, "reviewers", &[], vec![p.principal(0)]).await;
    let replay = completed(p.alice.call::<ops::RequestSubmit>(&input).await);
    assert_eq!(replay.wake, sent.wake);
    let mut changed = input.clone();
    changed.role.as_mut().unwrap().name = "another-role".into();
    assert_eq!(
        outcome(p.alice.call::<ops::RequestSubmit>(&changed).await),
        Outcome::CasConflict
    );
    changed = input.clone();
    changed.budget_claim = Some(RequestBudget {
        ledger: "tokens".into(),
        amount: 2,
    });
    assert_eq!(
        outcome(p.alice.call::<ops::RequestSubmit>(&changed).await),
        Outcome::CasConflict
    );
    input.role.as_mut().unwrap().multicast = true;
    assert_eq!(
        outcome(p.alice.call::<ops::RequestSubmit>(&input).await),
        Outcome::CasConflict
    );
}

/// §6.8 and §12.9. Only a named target that chose disclosure explains a refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_mention_refusal_can_explain_the_recipients_chosen_rule() {
    let p = Pair::new().await;
    let (alice, bob) = (p.principal(0), p.principal(1));
    let endpoint = p.fixture.members[1].endpoint();
    let mut manifest = endpoint
        .consent_manifest(bob)
        .await
        .unwrap()
        .unwrap()
        .statement;
    manifest.base_version = Some(manifest.version);
    manifest.version += 1;
    manifest.issued_at = endpoint.now();
    manifest.rules.push(
        rtk_proto::ConsentRule::new(
            rtk_proto::ConsentSubject::Principal(alice),
            rtk_proto::ConsentAction::Mention,
            rtk_proto::ConsentDecision::Deny,
            None,
            rtk_proto::ConsentScope::Global,
            None,
            true,
            None,
            None,
        )
        .unwrap(),
    );
    endpoint
        .configure_consent(Some(manifest), None)
        .await
        .unwrap();
    let mut named = p.message(p.main, "ask @member privately");
    named.mentions.push(rtk_proto::Mention {
        target: rtk_proto::MentionTarget::Principal(bob),
        start: 4,
        end: 11,
    });
    let message = p.send(&named).await;
    let report = eventually(async || {
        p.results(message)
            .await
            .into_iter()
            .find(|r| r.outcome.is_some())
    })
    .await;
    assert_eq!(report.principal, bob);
    assert_eq!(report.outcome, Some(Outcome::NotNotifiedRecipientPolicy));
    assert_eq!(
        report.published_reason,
        Some(format!("Mention denied for {alice} (global)"))
    );
    assert!(report.offer.is_none());
    assert!(!p.mentioned(message).await);
    let received = endpoint.body(message).await.unwrap();
    assert_eq!(
        received.mentions[0].state,
        MentionStateView::MentionUnresolved
    );
    assert!(received.mentions[0].org.is_none());
    p.role(0, "reviewers", &[], vec![bob]).await;
    let mut role = p.message(p.main, "ask @reviewers privately");
    role.role_mentions = vec![mention("reviewers", &role.text)];
    let message = p.send(&role).await;
    assert!(p.results(message).await.is_empty());
    assert!(!p.mentioned(message).await);
}

/// §6.8: role flags are private. Explicit mentions can lead to a subscription offer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn role_holders_stay_private_and_a_named_member_can_be_offered_the_thread() {
    let p = Pair::new().await;
    let (alice, bob) = (p.principal(0), p.principal(1));
    let thread = completed(
        p.alice
            .call::<ops::ThreadCreate>(&ThreadCreateRequest {
                default_burn: None,
                space: p.space,
                title: "deploys".into(),
                retention: None,
            })
            .await,
    )
    .thread;
    p.send(&p.message(thread, "opening the thread")).await;
    let followed = ThreadRequest {
        space: p.space,
        thread,
    };
    completed(p.bob.call::<ops::ThreadUnfollow>(&followed).await);

    let mut first = p.message(p.main, "ask @reviewers about it");
    first.role_mentions = vec![mention("reviewers", &first.text)];
    first.wake = WakeLevel::Normal;
    let preview = PreflightRequest {
        action: PreflightAction::Send(first.clone()),
        cached_only: true,
    };
    assert_eq!(
        outcome(p.alice.call::<ops::Preflight>(&preview).await),
        Outcome::MentionUnresolved
    );
    assert_eq!(
        outcome(p.alice.call::<ops::MessageSend>(&first).await),
        Outcome::MentionUnresolved,
        "the space has no such role yet"
    );
    p.role(0, "reviewers", &[], vec![alice, bob]).await;
    let first = p.send(&first).await;
    assert!(p.mentioned(first).await);
    assert!(p.results(first).await.is_empty());

    let mut second = p.message(thread, "now @reviewers in the thread");
    second.role_mentions = vec![mention("reviewers", &second.text)];
    let second = p.send(&second).await;
    assert!(p.results(second).await.is_empty());
    assert!(!p.mentioned(second).await);
    let mut named = p.message(thread, "ask @member");
    named.mentions.push(rtk_proto::Mention {
        target: rtk_proto::MentionTarget::Principal(bob),
        start: 4,
        end: 11,
    });
    let second = p.send(&named).await;
    let offer = SubscriptionRequest {
        space: p.space,
        thread,
        principal: bob,
    };
    assert_eq!(
        p.results(second).await,
        vec![MentionReport {
            principal: bob,
            outcome: Some(Outcome::ValidNotDelivered),
            published_reason: None,
            offer: Some(offer.clone()),
        }]
    );
    assert!(!p.mentioned(second).await);
    // The mention result above means the unfollow reached Alice in log order.
    // The broker also learned it, without learning which messages mention Bob.
    let mut wake = p.message(thread, "an update for followers");
    wake.wake = WakeLevel::Normal;
    wake.wake_targets = vec![bob];
    let MessageSendResult::Accepted(sent) =
        completed(p.alice.call::<ops::MessageSend>(&wake).await)
    else {
        panic!("expected the sequenced wake decision")
    };
    assert_eq!(sent.granted, WakeLevel::None);
    assert_eq!(
        sent.wake_outcome,
        Some(Outcome::WakeDenied {
            reason: Some(rtk_types::WakeReason::RecipientPolicy)
        })
    );
    // Unfollowing does not take away read access.
    p.held(&p.bob, &wake.text).await;
    assert_eq!(
        outcome(p.alice.call::<ops::SubscriptionRequest>(&offer).await),
        Outcome::DurablyQueued
    );
    let offers =
        async || completed(p.bob.call::<ops::SubscriptionList>(&page(p.space)).await).items;
    let open = eventually(async || offers().await.into_iter().next()).await;
    assert_eq!((open.thread, open.offered_by), (thread, alice));
    completed(p.bob.call::<ops::ThreadFollow>(&followed).await);
    assert!(offers().await.is_empty());

    // @all needs `mention:all`, which a role can confer.
    let mut group = p.message(p.main, "@all the build is green");
    group.role_mentions = vec![mention("@all", &group.text)];
    assert_eq!(
        outcome(p.alice.call::<ops::MessageSend>(&group).await),
        Outcome::PolicyDenied
    );
    p.role(0, "announcer", &["mention:all"], vec![alice]).await;
    let group = p.send(&group).await;
    assert!(p.mentioned(group).await);
    assert!(p.results(group).await.is_empty());
    let mut all = p.message(p.main, "calling @reviewers");
    all.role_mentions = vec![mention("reviewers", &all.text)];
    all.role_mentions[0].multicast = true;
    all.wake = WakeLevel::Normal;
    assert_eq!(
        outcome(p.alice.call::<ops::MessageSend>(&all).await),
        Outcome::WakeDenied {
            reason: Some(rtk_types::WakeReason::NoRight)
        }
    );
    p.role(
        1,
        "announcer",
        &["mention:all", "wake:multicast"],
        vec![alice],
    )
    .await;
    assert!(p.mentioned(p.send(&all).await).await);
}

/// §6.10, §14.7: a notice is cancelled by its author or by `space:admin`, and by nobody else.
/// §6.12: rotating the locator key needs `space:admin`; locators from before it keep resolving.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_notice_is_unpinned_and_the_locator_key_rotated_by_those_who_may() {
    let p = Pair::new().await;
    let notice = NoticeRequest {
        space: p.space,
        notice: rtk_proto::NoticePayload {
            safety: true,
            text: "maintenance at noon".into(),
            scope: "space".into(),
            expiry: rtk_env::Clock::now(&rtk_env::SystemClock)
                .saturating_add(DurationMs::from_hours(1)),
            supersedes: None,
        },
    };
    assert_eq!(
        outcome(p.bob.call::<ops::NoticePost>(&notice).await),
        Outcome::PolicyDenied
    );
    assert_eq!(
        outcome(p.alice.call::<ops::NoticePost>(&notice).await),
        Outcome::DurablyQueued
    );
    let pins =
        async |member: &Api| completed(member.call::<ops::NoticeList>(&page(p.space)).await).items;
    let pinned = eventually(async || pins(&p.bob).await.into_iter().next()).await;
    assert!(matches!(
        pinned.content,
        Some(MessageContent::Notice { safety: true, .. })
    ));
    let cancel = MessageRequest {
        message: pinned.message,
    };
    assert_eq!(
        outcome(p.bob.call::<ops::NoticeCancel>(&cancel).await),
        Outcome::PolicyDenied
    );
    eventually(async || pins(&p.alice).await.into_iter().next()).await;
    assert_eq!(
        outcome(p.alice.call::<ops::NoticeCancel>(&cancel).await),
        Outcome::DurablyQueued
    );
    for member in [&p.alice, &p.bob] {
        eventually(async || pins(member).await.is_empty().then_some(())).await;
    }

    let target = p.send(&p.message(p.main, "here")).await;
    let locate = LocateRequest {
        target: rtk_proto::LocatorTarget {
            space: p.space,
            kind: rtk_proto::LocatorKind::Message,
            seq: target.seq,
            header_digest: target.header_digest,
        },
        web: false,
    };
    let key = |located: &LocateResult| located.locator.decode().unwrap().key_id;
    let before = completed(p.bob.call::<ops::Locate>(&locate).await);
    let rotate = SpaceRequest { space: p.space };
    assert_eq!(
        outcome(p.bob.call::<ops::LocatorRotate>(&rotate).await),
        Outcome::PolicyDenied
    );
    assert_eq!(
        outcome(p.alice.call::<ops::LocatorRotate>(&rotate).await),
        Outcome::DurablyQueued
    );
    let after = eventually(async || {
        let located = completed(p.bob.call::<ops::Locate>(&locate).await);
        (key(&located) != key(&before)).then_some(located)
    })
    .await;
    for located in [before, after] {
        for member in [&p.alice, &p.bob] {
            let LocatorView::Message { message, .. } = completed(
                member
                    .call::<ops::LocatorResolve>(&LocatorResolveRequest {
                        locator: located.locator.clone(),
                    })
                    .await,
            ) else {
                panic!("a locator to a message");
            };
            assert_eq!(message.message, target);
        }
    }
}

/// §6.13: a restriction names who may write a register, by role or by member. Every endpoint
/// applies it as part of a write's validity, and it follows the role's holders.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_named_writers_write_a_restricted_register() {
    let p = Pair::new().await;
    let (alice, bob) = (p.principal(0), p.principal(1));
    let write = |register: &str, value: &str| StateWriteRequest {
        space: p.space,
        write: RegisterInput {
            register: register.into(),
            value: value.into(),
            if_seq: None,
        },
    };
    let restrict = async |writers: RegisterWriters| {
        let space = completed(
            p.alice
                .call::<ops::SpaceGet>(&SpaceRequest { space: p.space })
                .await,
        );
        p.alice
            .call::<ops::SpaceUpdate>(&SpaceUpdateRequest {
                space: p.space,
                if_generation: space.policy_generation,
                confidentiality: None,
                discoverability: None,
                retention: None,
                required_capabilities: None,
                required_proven: Vec::new(),
                policy: None,
                profile: None,
                history_policy: None,
                archive_custodians: None,
                witnesses: None,
                kt_max_staleness: None,
                verified_within: None,
                goes_public: false,
                register_writers: Some([("plan".to_owned(), writers)].into()),
                linked_ceiling: None,
            })
            .await
    };
    let planner = RegisterWriters {
        roles: vec!["planner".into()],
        principals: Vec::new(),
    };
    assert_eq!(
        outcome(restrict(planner.clone()).await),
        Outcome::NotFound,
        "the space has no such role"
    );
    p.role(0, "planner", &[], vec![alice]).await;
    completed(restrict(planner.clone()).await);
    let writers = eventually(async || {
        let table = completed(
            p.bob
                .call::<ops::StateWriters>(&SpaceRequest { space: p.space })
                .await,
        );
        (!table.is_empty()).then_some(table)
    })
    .await;
    assert_eq!(writers, [("plan".to_owned(), planner)].into());
    assert_eq!(
        outcome(p.bob.call::<ops::StateWrite>(&write("plan", "mine")).await),
        Outcome::PolicyDenied
    );
    // A register the policy does not name stays open to everybody.
    for (member, register) in [(&p.alice, "plan"), (&p.bob, "status")] {
        assert_eq!(
            outcome(
                member
                    .call::<ops::StateWrite>(&write(register, "set"))
                    .await
            ),
            Outcome::DurablyQueued
        );
        let read = StateReadRequest {
            space: p.space,
            register: register.into(),
            after: None,
            limit: 1,
        };
        for reader in [&p.alice, &p.bob] {
            eventually(
                async || match reader.call::<ops::StateRead>(&read).await.reply {
                    Reply::Completed { .. } => Some(()),
                    Reply::Reported { .. } => None,
                },
            )
            .await;
        }
    }
    let mut query = page(p.space);
    query.limit = 1;
    for name in ["plan", "status"] {
        let listed = completed(p.bob.call::<ops::StateList>(&query).await);
        assert_eq!(listed.items.len(), 1);
        assert_eq!(listed.items[0].space, p.space);
        assert_eq!(listed.items[0].register, name);
        query.cursor = listed.next_cursor;
    }
    assert!(query.cursor.is_none());
    p.role(1, "planner", &[], vec![bob]).await;
    assert_eq!(
        outcome(
            p.alice
                .call::<ops::StateWrite>(&write("plan", "late"))
                .await
        ),
        Outcome::PolicyDenied
    );
    assert_eq!(
        outcome(p.bob.call::<ops::StateWrite>(&write("plan", "mine")).await),
        Outcome::DurablyQueued
    );
}

/// §11.2: quiet hours reach the broker, which holds a wake back and tells its sender that the
/// recipient's policy did. The broker keeps the latest choice of any of the principal's devices,
/// so a choice made again here counts again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quiet_hours_hold_back_a_wake_at_the_broker() {
    let p = Pair::new().await;
    let bob = p.principal(1);
    let minute = rtk_env::Clock::now(&rtk_env::SystemClock).as_millis() / 60_000 % 1440;
    let clock = |minute: u64| format!("{:02}:{:02}", minute % 1440 / 60, minute % 60);
    let hours = QuietHours {
        from: clock(minute + 1440 - 60),
        until: clock(minute + 60),
        utc_offset_minutes: 0,
        ceiling: WakeLevel::None,
    };
    let request = |hours| QuietHoursRequest {
        principal: None,
        hours,
    };
    let mut wrong = hours.clone();
    wrong.until = "24:00".into();
    assert_eq!(
        outcome(
            p.bob
                .call::<ops::QuietHoursSet>(&request(Some(wrong)))
                .await
        ),
        Outcome::Malformed
    );
    let applied = |at_broker| QuietHoursView {
        hours: Some(hours.clone()),
        broker: BrokerQuietHours::Applied { hours: at_broker },
    };
    let set = request(Some(hours.clone()));
    let shown = async || completed(p.bob.call::<ops::QuietHoursGet>(&Empty {}).await);
    assert_eq!(
        completed(p.bob.call::<ops::QuietHoursSet>(&set).await),
        applied(Some(hours.clone()))
    );
    assert_eq!(shown().await, applied(Some(hours.clone())));
    // Another device of Bob's clears them, with a clock a minute ahead.
    let elsewhere = rtk_broker::wire::QuietHoursSubmit {
        at: rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_mins(1)),
        hours: None,
        tighten: false,
    };
    let client = p.fixture.members[1].sequencer().await.unwrap();
    let _: rtk_broker::wire::AuthorityAck = client
        .request(&elsewhere, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(shown().await, applied(None));
    assert_eq!(
        completed(p.bob.call::<ops::QuietHoursSet>(&set).await),
        applied(Some(hours.clone())),
        "the same hours again are a new choice"
    );
    let explained = async |text: &str| {
        let mut wake = p.message(p.main, text);
        wake.wake = WakeLevel::Normal;
        wake.wake_targets = vec![bob];
        let message = p.send(&wake).await;
        completed(
            p.alice
                .call::<ops::Explain>(&ExplainRequest {
                    target: ExplainTarget::Wake(message),
                    diagram: false,
                })
                .await,
        )
        .wake
        .unwrap()
    };
    let held = explained("asleep?").await;
    assert_eq!(held.granted, WakeLevel::None);
    assert_eq!(
        held.outcome,
        Some(Outcome::WakeDenied {
            reason: Some(rtk_types::WakeReason::RecipientPolicy)
        })
    );
    // The answer to the send itself says so too, on a broker that is not this daemon's own.
    let mut wake = p.message(p.main, "still asleep?");
    wake.wake = WakeLevel::Normal;
    wake.wake_targets = vec![bob];
    let MessageSendResult::Accepted(sent) =
        completed(p.alice.call::<ops::MessageSend>(&wake).await)
    else {
        panic!("wake was not accepted")
    };
    assert_eq!(
        (sent.granted, &sent.wake_outcome),
        (WakeLevel::None, &held.outcome)
    );
    wake.text = "is anybody else there?".into();
    wake.idempotency_key = RequestId::from_bytes([77; 16]);
    wake.wake_targets.push(PrincipalId::from_bytes([9; 16]));
    assert_eq!(
        outcome(p.alice.call::<ops::MessageSend>(&wake).await),
        Outcome::NotAdmitted
    );
    // A preview can't know of hours Bob keeps to himself, and says so (§21.5). Once he shows that he
    // has some now, it no longer promises the wake: what still gets through them stays with him.
    let hidden = "quiet hours that recipients do not show";
    let previewed = async || {
        let action = PreflightAction::Send(MessageSendRequest {
            wake: WakeLevel::Normal,
            wake_targets: vec![bob],
            ..p.message(p.main, "would this wake you?")
        });
        let preview = completed(
            p.alice
                .call::<ops::Preflight>(&PreflightRequest {
                    action,
                    cached_only: true,
                })
                .await,
        );
        assert!(preview.unknown.iter().any(|item| item == hidden));
        let row = preview.recipients.iter().find(|row| row.principal == bob);
        let wake = row.unwrap().wake;
        let said = format!("wake of {bob}, who shows quiet hours now");
        (wake, preview.unknown.contains(&said))
    };
    let asleep = p.fixture.members[1].endpoint();
    asleep.publish_contact_consent(p.space).await.unwrap();
    eventually(async || (previewed().await == (Some(WakeLevel::Normal), false)).then_some(()))
        .await;
    asleep.declare_availability(true, true, None).await.unwrap();
    eventually(async || (previewed().await == (None, true)).then_some(())).await;
    completed(p.bob.call::<ops::QuietHoursSet>(&request(None)).await);
    let woken = explained("awake?").await;
    assert_eq!((woken.granted, woken.outcome), (WakeLevel::Normal, None));
}

/// §6.6: the member that arranges a quorum wake sends its message, with the wake, once enough
/// members have acknowledged; one whose deadline passes first ends `expired-unmet`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quorum_wake_fires_once_and_an_unmet_one_expires() {
    let p = Pair::new().await;
    let (alice, bob) = (p.principal(0), p.principal(1));
    let first = p.send(&p.message(p.main, "please read")).await;
    let second = p.send(&p.message(p.main, "please read too")).await;
    let arrange = |quorum: u8, message, required, wait: DurationMs| QuorumArrangeRequest {
        private: quorum == 1,
        space: p.space,
        quorum: RequestId::from_bytes([quorum; 16]),
        target: QuorumTarget::Message(message),
        required,
        participants: vec![alice, bob],
        deadline: rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(wait),
        wake: WakeLevel::Normal,
        wake_targets: vec![bob],
        text: format!("quorum {quorum} is met"),
    };
    let met = arrange(1, first, 1, DurationMs::from_mins(5));
    let unmet = arrange(2, second, 2, DurationMs::from_secs(2));
    for quorum in [&met, &unmet] {
        let view = completed(p.alice.call::<ops::QuorumArrange>(quorum).await);
        assert_eq!(view.private, quorum.private);
        assert_eq!((view.outcome, view.arrived), (None, Vec::new()));
    }
    let acknowledge = AckRequest {
        message: first,
        acted_upon: false,
        preserve_for_report: None,
    };
    assert_eq!(
        outcome(p.bob.call::<ops::Ack>(&acknowledge).await),
        Outcome::DurablyQueued
    );
    let woken = p.held(&p.bob, "quorum 1 is met").await;
    let wake = completed(
        p.bob
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Wake(woken),
                diagram: false,
            })
            .await,
    )
    .wake
    .unwrap();
    assert_eq!(wake.granted, WakeLevel::Normal);
    let ended = eventually(async || {
        let listed = completed(p.alice.call::<ops::QuorumList>(&page(p.space)).await).items;
        listed
            .iter()
            .all(|view| view.outcome.is_some())
            .then_some(listed)
    })
    .await;
    assert_eq!(
        ended
            .iter()
            .map(|view| (view.outcome.clone(), view.arrived.clone()))
            .collect::<Vec<_>>(),
        [
            (Some(Outcome::Fired), vec![bob]),
            (Some(Outcome::ExpiredUnmet), Vec::new()),
        ]
    );
    // Arranging it again reads how it ended and sends nothing more.
    assert_eq!(
        completed(p.alice.call::<ops::QuorumArrange>(&met).await).outcome,
        Some(Outcome::Fired)
    );
    let search = SearchRequest {
        space: Some(p.space),
        query: "quorum".into(),
        page: page(p.space),
    };
    assert_eq!(
        completed(p.bob.call::<ops::MessageSearch>(&search).await)
            .items
            .len(),
        1
    );
}
