//! What a member can do with a space over its life, through the daemon's local API and the native
//! broker: closing it (PRD §8.4), the burns that wait for an event (§8.4–§8.6), burning one's own
//! copy (§8.2), `hide-until-floor` (§8.3), sharing history with a newcomer (§7.3) and size
//! padding (§5).
#![cfg(unix)]

#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod support;

use api::{Api, completed};
use rtk_api::{dto::*, ops};
use rtk_sdk::BlobTransport;
use rtk_store::PrimaryStore;
use rtk_types::{
    BurnTrigger, DurationMs, MessageRef, Outcome, PrincipalId, RequestId, RetentionClass, SpaceId,
    ThreadId, WakeLevel,
};
use support::{Fixture, WAIT, until};

struct Life {
    f: Fixture,
    /// The local API of each member's daemon. The first administers the space.
    api: Vec<Api>,
    next: std::sync::atomic::AtomicU8,
}

impl Life {
    async fn new() -> Self {
        Self::with_fixture(Fixture::new().await).await
    }

    async fn with_fixture(f: Fixture) -> Self {
        let mut api = Vec::new();
        for (dir, member) in f.dirs.iter().zip(&f.members) {
            api.push(Api::start(dir.path(), member.clone()).await);
        }
        Self {
            f,
            api,
            next: 1.into(),
        }
    }
    fn space(&self) -> SpaceId {
        self.f.space
    }
    fn key(&self) -> RequestId {
        let next = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        RequestId::from_bytes([next; 16])
    }
    fn message(&self, text: &str, burn: Option<MessageBurnChoice>) -> MessageSendRequest {
        MessageSendRequest {
            automatic: None,
            role_mentions: Vec::new(),
            audience: Vec::new(),
            space: self.space(),
            thread: None,
            text: text.into(),
            idempotency_key: self.key(),
            reply_to: None,
            quote: None,
            mentions: Vec::new(),
            refs: Vec::new(),
            attachments: Vec::new(),
            wake: WakeLevel::None,
            wake_targets: Vec::new(),
            retention: None,
            burn,
            derivative_policy: None,
        }
    }
    /// `from` sends the message; returns once every other member of the space reads it.
    async fn send(&self, from: usize, request: MessageSendRequest) -> MessageRef {
        let sent = self.api[from].call::<ops::MessageSend>(&request).await;
        assert!(
            matches!(
                sent.reply,
                Reply::Completed { .. }
                    | Reply::Reported {
                        outcome: Outcome::DurablyQueued,
                        ..
                    }
            ),
            "{sent:?}"
        );
        let mut found = None;
        until(async || {
            found = self.kept(from, &request.text).await;
            found.is_some()
        })
        .await;
        let message = found.unwrap();
        for member in 0..2 {
            until(async || self.read(member, message).await.is_ok()).await;
        }
        message
    }
    /// The message with `text` in the member's own history. The search index leaves out what may
    /// be viewed only so often (§8.3).
    async fn kept(&self, member: usize, text: &str) -> Option<MessageRef> {
        let endpoint = self.f.members[member].endpoint();
        for entry in endpoint.history(self.space()).await.unwrap() {
            if let Ok(body) = endpoint.body(entry.message).await
                && matches!(&body.payload, rtk_proto::Payload::Text(held) if held.text == text)
            {
                return Some(entry.message);
            }
        }
        None
    }
    async fn find(&self, member: usize, text: &str) -> Option<MessageRef> {
        let page = PageRequest {
            space: Some(self.space()),
            cursor: None,
            limit: 64,
        };
        completed(
            self.api[member]
                .call::<ops::MessageSearch>(&SearchRequest {
                    space: Some(self.space()),
                    query: text.split(' ').next().unwrap().into(),
                    page,
                })
                .await,
        )
        .items
        .into_iter()
        .find(|view| view.text.as_deref() == Some(text) && view.shared.is_none())
        .map(|view| view.message)
    }
    async fn read(&self, member: usize, message: MessageRef) -> Result<MessageView, Outcome> {
        match self.api[member]
            .call::<ops::MessageRead>(&MessageRequest { message })
            .await
            .reply
        {
            Reply::Completed { result } => Ok(result),
            Reply::Reported { outcome, .. } => Err(outcome),
        }
    }
    /// What the broker's store holds of a message: nothing once it burned.
    async fn host(&self, message: MessageRef) -> Option<rtk_broker::wire::MessageRecord> {
        let store =
            rtk_store::SqlitePrimaryStore::open(self.f.dirs[0].path().join("broker/primary.db"))
                .unwrap();
        let item = store
            .read_space_from(message.space, message.seq, 1)
            .await
            .unwrap()
            .into_iter()
            .find(|item| item.seq == message.seq)?;
        match rtk_broker::wire::LogRecord::decode(&item.ciphertext).unwrap() {
            rtk_broker::wire::LogRecord::Message(record) => Some(record),
            _ => None,
        }
    }
    async fn gone(&self, member: usize, message: MessageRef) {
        until(async || {
            matches!(
                self.read(member, message).await,
                Err(Outcome::TargetBurned | Outcome::NotVisible)
            )
        })
        .await;
    }
    async fn view(&self, member: usize) -> SpaceView {
        let space = self.space();
        completed(
            self.api[member]
                .call::<ops::SpaceGet>(&SpaceRequest { space })
                .await,
        )
    }
    /// The first member lets members share history with newcomers; returns once all applied it.
    async fn allow_sharing(&self) {
        let generation = self.view(0).await.policy_generation;
        completed(
            self.api[0]
                .call::<ops::SpaceUpdate>(&SpaceUpdateRequest {
                    register_writers: None,
                    linked_ceiling: None,
                    space: self.space(),
                    if_generation: generation,
                    confidentiality: None,
                    discoverability: None,
                    retention: None,
                    required_capabilities: None,
                    required_proven: Vec::new(),
                    policy: None,
                    profile: None,
                    history_policy: Some(HistoryPolicy::ReShare),
                    archive_custodians: None,
                    witnesses: None,
                    kt_max_staleness: None,
                    verified_within: None,
                    goes_public: false,
                })
                .await,
        );
        let generation = self.view(0).await.policy_generation;
        for member in [1, 2] {
            until(async || self.view(member).await.policy_generation == generation).await;
        }
    }
    /// The title `member` lists for `thread`, if it lists it.
    async fn title(&self, member: usize, thread: ThreadId) -> Option<String> {
        let page = PageRequest {
            space: Some(self.space()),
            cursor: None,
            limit: 64,
        };
        completed(self.api[member].call::<ops::ThreadList>(&page).await)
            .items
            .into_iter()
            .find(|view| view.thread == thread)
            .map(|view| view.title)
    }
    /// The first member changes the retention envelope; returns once the second applied it.
    async fn envelope(&self, floor: DurationMs, default_burn: Option<BurnTrigger>) {
        let current = self.view(0).await.policy_generation;
        completed(
            self.api[0]
                .call::<ops::SpacePolicySetEnvelope>(&EnvelopeRequest {
                    existing_messages: None,
                    space: self.space(),
                    if_generation: current,
                    retention: RetentionClass::new(floor, Some(DurationMs::from_days(30))).unwrap(),
                    allowed_triggers: vec![
                        BurnTriggerKind::ViewOnce,
                        BurnTriggerKind::AfterAck,
                        BurnTriggerKind::OnOperationalClose,
                        BurnTriggerKind::OnDisputeClose,
                        BurnTriggerKind::OnSpaceClose,
                        BurnTriggerKind::AfterDuration,
                    ],
                    default_burn,
                    compact_tombstones: false,
                    force_mls_update: true,
                    reporting: false,
                    auditor: None,
                })
                .await,
        );
        let changed = self.view(0).await.policy_generation;
        assert_ne!(changed, current);
        until(async || self.view(1).await.policy_generation == changed).await;
    }
    /// The first member admits the third, who reads the space from then on.
    async fn admit_newcomer(&self) -> PrincipalId {
        let (host, newcomer) = (&self.f.members[0], &self.f.members[2]);
        let invitation = host
            .endpoint()
            .invite(self.space(), newcomer.principal())
            .await
            .unwrap();
        let rtk_sdk::JoinDecision::Offer(offer) = newcomer
            .endpoint()
            .consider_invitation(invitation)
            .await
            .unwrap()
        else {
            panic!("test manifest allows admission")
        };
        let pending = host.endpoint().admit(*offer).await.unwrap();
        host.sequencer()
            .await
            .unwrap()
            .wait_accepted(pending.commit, WAIT)
            .await
            .unwrap();
        newcomer
            .endpoint()
            .accept_welcome(host.endpoint().welcome(pending).await.unwrap())
            .await
            .unwrap();
        for member in &self.f.members {
            until(async || {
                let info = member.endpoint().space_info(self.space()).await.unwrap();
                info.members.contains(&newcomer.principal())
            })
            .await;
        }
        newcomer.principal()
    }
    async fn close(self) {
        for api in self.api {
            api.close().await;
        }
        self.f.close().await;
    }
}

fn burn(trigger: BurnTrigger, hide_until_floor: bool) -> Option<MessageBurnChoice> {
    Some(MessageBurnChoice {
        request: None,
        triggers: vec![trigger],
        hide_until_floor,
    })
}

fn assert_outcome<T: std::fmt::Debug>(response: &Response<T>, expected: Outcome) {
    assert!(
        matches!(&response.reply, Reply::Reported { outcome, .. } if *outcome == expected),
        "expected {expected}: {response:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_a_space_burns_what_was_to_burn_with_it_and_leaves_the_rest_readable() {
    let life = Life::new().await;
    let space = life.space();
    let kept = life.send(0, life.message("kept", None)).await;
    let brief = life
        .send(
            1,
            life.message("until the end", burn(BurnTrigger::OnSpaceClose, false)),
        )
        .await;
    let request = SpaceRequest { space };
    // Only an administrator closes a general space.
    assert_outcome(
        &life.api[1].call::<ops::SpaceClose>(&request).await,
        Outcome::PolicyDenied,
    );
    assert!(life.read(0, brief).await.is_ok());
    let closed = completed(life.api[0].call::<ops::SpaceClose>(&request).await);
    // Asking again names the same statement.
    assert_eq!(
        completed(life.api[0].call::<ops::SpaceClose>(&request).await),
        closed
    );
    for member in 0..2 {
        until(async || life.view(member).await.closed.is_some()).await;
        let by = life.view(member).await.closed.unwrap().by;
        assert_eq!(by, life.f.members[0].principal());
        life.gone(member, brief).await;
        assert_eq!(
            life.read(member, kept).await.unwrap().text.as_deref(),
            Some("kept")
        );
        // Nothing new: not a message, not a member, not a policy.
        assert_outcome(
            &life.api[member]
                .call::<ops::MessageSend>(&life.message("too late", None))
                .await,
            Outcome::PolicyDenied,
        );
    }
    assert_outcome(
        &life.api[0]
            .call::<ops::SpaceInvite>(&InviteRequest {
                space,
                target: PrincipalTarget::Id {
                    principal: life.f.members[2].principal(),
                },
                note: None,
            })
            .await,
        Outcome::PolicyDenied,
    );
    // The sequencer burned it too, with the statement as its authorization, which each member
    // checks before its copy counts as burned.
    until(async || life.host(brief).await.is_none()).await;
    assert!(life.host(kept).await.is_some());
    until(async || {
        life.f.members[1]
            .endpoint()
            .history_entry(brief)
            .await
            .unwrap()
            .is_some_and(|entry| entry.status == rtk_sdk::HistoryStatus::Burned)
    })
    .await;
    // What is left can still be burned by whoever wrote it.
    completed(
        life.api[0]
            .call::<ops::Burn>(&BurnRequest {
                message: kept,
                preserve_for_report: None,
            })
            .await,
    );
    life.gone(1, kept).await;
    life.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_burns_once_every_recipient_acknowledged_it() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    life.admit_newcomer().await;
    let message = life
        .send(
            0,
            life.message("read and burn", burn(BurnTrigger::AfterAck, false)),
        )
        .await;
    until(async || life.read(2, message).await.is_ok()).await;
    let ack = async |member: usize| {
        assert_outcome(
            &life.api[member]
                .call::<ops::Ack>(&AckRequest {
                    message,
                    acted_upon: false,
                    preserve_for_report: None,
                })
                .await,
            Outcome::DurablyQueued,
        );
    };
    ack(1).await;
    // One recipient has not acknowledged yet, so it stays, for the others too.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    for member in 0..3 {
        assert!(life.read(member, message).await.is_ok(), "member {member}");
    }
    ack(2).await;
    for member in 0..3 {
        life.gone(member, message).await;
    }
    until(async || life.host(message).await.is_none()).await;
    // The device's own burn acknowledgment is not the broker's deletion claim.
    let sender = life.f.members[0].endpoint();
    until(async || {
        sender.receipts(message).await.unwrap().iter().any(|r| {
            r.kind() == rtk_proto::ReceiptKind::Burned
                && matches!(r.issuer(), rtk_proto::Issuer::Broker(_))
        })
    })
    .await;
    let trace = completed(
        life.api[0]
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Message(message),
                diagram: false,
            })
            .await,
    );
    assert_eq!(trace.target, ExplainTarget::Message(message));
    assert!(!trace.burns.is_empty());
    assert!(
        trace
            .denials
            .iter()
            .any(|d| d.outcome == Outcome::TargetBurned)
    );
    life.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn latest_only_waits_for_every_recipient_of_the_replacement() {
    let life = Life::new().await;
    life.admit_newcomer().await;
    let space = life.space();
    let thread = life.thread().await;
    let writer = life.f.members[0].endpoint();
    let recipient = writer
        .accept_reports(
            false,
            DurationMs::from_days(1),
            writer.now().saturating_add(DurationMs::from_days(2)),
            "no onward disclosure".into(),
        )
        .await
        .unwrap();
    let declaration = writer
        .declare_reporting(rtk_sdk::ReportingPolicy {
            space,
            recipient: Some(recipient),
        })
        .await
        .unwrap();
    life.accepted(0, declaration).await;
    let mode = writer
        .coordinate(
            space,
            rtk_delivery::CoordinationCommand::RegisterHistory {
                register: "plan".into(),
                history: rtk_delivery::RegisterHistory::LatestOnly(BurnTrigger::AfterAck),
            },
        )
        .await
        .unwrap();
    life.accepted(0, mode).await;
    let write = async |value: u8| {
        let id = writer
            .write_register(space, thread, "plan".into(), vec![value], None)
            .await
            .unwrap();
        life.accepted(0, id).await
    };
    let first = write(1).await;
    let middle = write(9).await;
    let reader = life.f.members[1].endpoint();
    reader.burn_local(middle).await.unwrap();
    assert_eq!(
        reader
            .register(space, "plan".into())
            .await
            .unwrap()
            .unwrap()
            .seq,
        first.seq
    );
    let latest = write(2).await;
    let ack = async |member: usize, preserve_for_report: Option<bool>| {
        life.api[member]
            .call::<ops::Ack>(&AckRequest {
                message: latest,
                acted_upon: false,
                preserve_for_report,
            })
            .await
    };
    // The offer names this device's displaced value, even though both acknowledge
    // the same replacement. Neither offer issues the receipt.
    for (member, prior) in [(1, first), (2, middle)] {
        let offer = ack(member, None).await;
        assert_outcome(&offer, Outcome::Malformed);
        let Reply::Reported {
            reason: Some(reason),
            ..
        } = offer.reply
        else {
            panic!("missing offer")
        };
        assert!(reason.contains("preserve_for_report"));
        assert!(
            reason.contains(&format!("sequence {}", prior.seq.0)),
            "{reason}"
        );
    }
    assert_outcome(&ack(1, Some(true)).await, Outcome::DurablyQueued);
    assert_eq!(reader.preserved_report(first).await.unwrap().source, first);
    assert!(reader.preserved_report(latest).await.is_err());
    // Each member must retain its own prior value until the last acknowledgment.
    for (index, member) in life.f.members.iter().enumerate() {
        let prior = if index == 1 { first } else { middle };
        assert!(member.endpoint().body(prior).await.is_ok());
    }
    assert_outcome(&ack(2, Some(false)).await, Outcome::DurablyQueued);
    for (index, member) in life.f.members.iter().enumerate() {
        let prior = if index == 1 { first } else { middle };
        until(async || member.endpoint().erasure(prior).await.unwrap() != rtk_sdk::Erasure::Held)
            .await;
        assert_eq!(
            member
                .endpoint()
                .register(space, "plan".into())
                .await
                .unwrap()
                .unwrap()
                .seq,
            latest.seq
        );
    }
    assert_eq!(reader.preserved_report(first).await.unwrap().source, first);
    assert!(
        life.f.members[2]
            .endpoint()
            .preserved_report(middle)
            .await
            .is_err()
    );
    reader.burn_local(latest).await.unwrap();
    assert!(
        reader
            .register(space, "plan".into())
            .await
            .unwrap()
            .is_none()
    );
    life.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thread_default_replaces_space_default_and_messages_can_tighten_it() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, Some(BurnTrigger::AfterAck))
        .await;
    let trigger = BurnTrigger::AfterDuration {
        after: DurationMs::from_hours(2),
    };
    let thread = completed(
        life.api[0]
            .call::<ops::ThreadCreate>(&ThreadCreateRequest {
                space: life.space(),
                title: "updates".into(),
                retention: None,
                default_burn: Some(BurnChoice {
                    triggers: vec![trigger],
                    hide_until_floor: false,
                }),
            })
            .await,
    )
    .thread;
    until(async || life.title(1, thread).await.as_deref() == Some("updates")).await;
    let mut message = life.message("from another member", None);
    message.thread = Some(thread);
    let first = life.send(1, message).await;
    assert_eq!(
        life.host(first)
            .await
            .unwrap()
            .header
            .statement
            .burn_class
            .triggers
            .triggers(),
        &[trigger]
    );
    let mut message = life.message("also on close", burn(BurnTrigger::OnSpaceClose, false));
    message.thread = Some(thread);
    let second = life.send(0, message).await;
    assert_eq!(
        life.host(second)
            .await
            .unwrap()
            .header
            .statement
            .burn_class
            .triggers,
        rtk_types::BurnClass::new([trigger, BurnTrigger::OnSpaceClose])
    );
    life.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_and_its_inputs_burn_when_it_is_cancelled() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, Some(BurnTrigger::OnOperationalClose))
        .await;
    let submit = async |byte: u8| {
        let request = RequestId::from_bytes([byte; 16]);
        completed(
            life.api[0]
                .call::<ops::RequestSubmit>(&RequestSubmitRequest {
                    budget_claim: None,
                    role: None,
                    independently_reproducible_evidence: false,
                    space: life.space(),
                    thread: life.f.members[0]
                        .endpoint()
                        .space_info(life.space())
                        .await
                        .unwrap()
                        .main_thread,
                    request,
                    operation: "send".into(),
                    args: serde_json::json!({"input": byte}),
                    capability_ref: None,
                    parent_request: None,
                    deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                        .saturating_add(DurationMs::from_hours(1)),
                    wake: WakeLevel::None,
                    targets: Vec::new(),
                    idempotency_key: request,
                })
                .await,
        );
        request
    };
    let cancelled = submit(201).await;
    let open = submit(202).await;
    let message_of = async |member: usize, request: RequestId| {
        let mut found = None;
        until(async || {
            found = life.f.members[member]
                .endpoint()
                .history(life.space())
                .await
                .unwrap()
                .into_iter()
                .filter(|entry| entry.kind == rtk_types::Kind::Request)
                .nth(usize::from(request == open))
                .map(|entry| entry.message);
            found.is_some()
        })
        .await;
        found.unwrap()
    };
    let (gone, kept) = (message_of(1, cancelled).await, message_of(1, open).await);
    completed(
        life.api[0]
            .call::<ops::RequestCancel>(&CancelRequest {
                space: life.space(),
                request: cancelled,
                reason: "not needed".into(),
            })
            .await,
    );
    for member in 0..2 {
        life.gone(member, gone).await;
        assert!(life.read(member, kept).await.is_ok(), "member {member}");
    }
    until(async || life.host(gone).await.is_none()).await;
    assert!(life.host(kept).await.is_some());
    life.close().await;
}

impl Life {
    /// The first member asks something of `target`, or of everybody.
    async fn ask(&self, byte: u8, target: Option<PrincipalId>) -> RequestId {
        self.ask_under(byte, target, None).await
    }
    async fn ask_under(
        &self,
        byte: u8,
        target: Option<PrincipalId>,
        parent: Option<RequestId>,
    ) -> RequestId {
        let request = RequestId::from_bytes([byte; 16]);
        completed(
            self.api[0]
                .call::<ops::RequestSubmit>(&RequestSubmitRequest {
                    budget_claim: None,
                    role: None,
                    independently_reproducible_evidence: false,
                    space: self.space(),
                    thread: self.thread().await,
                    request,
                    operation: "send".into(),
                    args: serde_json::json!({"input": byte}),
                    capability_ref: None,
                    parent_request: parent,
                    deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                        .saturating_add(DurationMs::from_hours(1)),
                    wake: WakeLevel::None,
                    targets: target.into_iter().collect(),
                    idempotency_key: request,
                })
                .await,
        );
        request
    }
    async fn thread(&self) -> rtk_types::ThreadId {
        let info = self.f.members[0].endpoint().space_info(self.space()).await;
        info.unwrap().main_thread
    }
    /// `member` queued `id`: what the sequencer made of it, once every reader applied it.
    async fn accepted(&self, member: usize, id: rtk_sdk::OutboxId) -> MessageRef {
        let sender = &self.f.members[member];
        let client = sender.sequencer().await.unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        let message = sender.endpoint().sent_ref(id).await.unwrap();
        for reader in &self.f.members {
            let Ok(info) = reader.endpoint().space_info(self.space()).await else {
                continue;
            };
            if info.members.contains(&reader.principal()) {
                until(async || {
                    let info = reader.endpoint().space_info(self.space()).await.unwrap();
                    info.cursor >= message.seq
                })
                .await;
            }
        }
        message
    }
    /// The second member claims the request and answers it.
    async fn answer(&self, request: RequestId, output: &[u8]) -> MessageRef {
        let worker = self.f.members[1].endpoint();
        let (space, thread) = (self.space(), self.thread().await);
        until(async || {
            worker
                .request_snapshot(space, request)
                .await
                .unwrap()
                .is_some()
        })
        .await;
        let claim = worker
            .claim(space, thread, request, rtk_types::Generation(1))
            .await
            .unwrap();
        self.accepted(1, claim).await;
        let result = worker
            .send_result(
                space,
                thread,
                request,
                rtk_proto::ResultStatus::Completed,
                output.to_vec(),
            )
            .await
            .unwrap();
        self.accepted(1, result).await
    }
    /// A message of `member` that belongs to `request`.
    async fn about(
        &self,
        member: usize,
        request: RequestId,
        text: &str,
        burn: Option<BurnTrigger>,
        change: Option<rtk_proto::StateChange>,
    ) -> MessageRef {
        let mut compose = rtk_sdk::Compose::new(
            self.space(),
            self.thread().await,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.burn = burn.map(|trigger| rtk_proto::HeaderBurnClass {
            triggers: rtk_types::BurnClass::new([trigger]),
            hide_until_floor: false,
        });
        compose.request = Some(rtk_sdk::RequestHeader {
            request_id: request,
            parent: None,
            op_class: rtk_types::OpClass::Inform,
            effect_class: None,
            capability: None,
            effect_key: None,
        });
        compose.state_change = change.map(|change| (change, rtk_types::Generation(0)));
        let id = self.f.members[member]
            .endpoint()
            .send(compose)
            .await
            .unwrap();
        self.accepted(member, id).await
    }
}

/// PRD §8.6, §12.4: evidence that waits for a dispute to end is not everybody's to end. The
/// worker is no party that may resolve one, and the third member knows the request by its header
/// alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_party_closes_a_request_for_the_others() {
    let life = Life::new().await;
    life.admit_newcomer().await;
    life.envelope(DurationMs::ZERO, None).await;
    let request = life.ask(211, Some(life.f.members[1].principal())).await;
    life.answer(request, b"done").await;
    let trigger = Some(BurnTrigger::OnDisputeClose);
    let evidence = life.about(0, request, "evidence", trigger, None).await;
    assert!(life.read(2, evidence).await.is_ok());
    for change in [
        rtk_proto::StateChange::Dispute,
        rtk_proto::StateChange::ResolveDispute,
    ] {
        life.about(1, request, "closing it for you", None, Some(change))
            .await;
    }
    for member in 0..3 {
        assert!(life.read(member, evidence).await.is_ok(), "member {member}");
    }
    assert!(life.host(evidence).await.is_some());
    // The requester's word ends it.
    life.about(
        0,
        request,
        "settled",
        None,
        Some(rtk_proto::StateChange::ResolveDispute),
    )
    .await;
    life.gone(2, evidence).await;
    until(async || life.host(evidence).await.is_none()).await;
    life.close().await;
}

/// PRD §8.1, §8.4: `on-operational-close` is for what goes into a request, not for what comes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_result_outlives_the_close_that_burns_its_inputs() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, Some(BurnTrigger::OnOperationalClose))
        .await;
    let request = life.ask(212, None).await;
    let trigger = Some(BurnTrigger::OnOperationalClose);
    let input = life.about(0, request, "an input", trigger, None).await;
    let result = life.answer(request, b"the answer").await;
    for member in 0..2 {
        life.gone(member, input).await;
        assert!(life.read(member, result).await.is_ok(), "member {member}");
    }
    until(async || life.host(input).await.is_none()).await;
    assert!(life.host(result).await.is_some());
    life.close().await;
}

/// PRD §8.3, §8.4: a trigger that could never fire is refused, not accepted in silence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_without_a_request_waits_for_none() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, Some(BurnTrigger::OnOperationalClose))
        .await;
    for trigger in [BurnTrigger::OnOperationalClose, BurnTrigger::OnDisputeClose] {
        let refused = life.message("never burns", burn(trigger, false));
        assert_outcome(
            &life.api[0].call::<ops::MessageSend>(&refused).await,
            Outcome::PolicyDenied,
        );
    }
    let plain = life.send(0, life.message("an ordinary one", None)).await;
    let class = life.host(plain).await.unwrap().header.statement.burn_class;
    assert_eq!(class, Default::default());
    life.close().await;
}

/// §8.4–6. A normal send can bind an input to one request, independently of a reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_names_the_request_whose_end_burns_it() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let first = life.ask(195, None).await;
    let other = life.ask(196, None).await;
    let mut send = life.message("instructions", burn(BurnTrigger::OnOperationalClose, false));
    let mut unknown = send.clone();
    unknown.burn.as_mut().unwrap().request = Some(RequestId::from_bytes([197; 16]));
    assert_outcome(
        &life.api[0]
            .call::<ops::Preflight>(&PreflightRequest {
                action: PreflightAction::Send(unknown.clone()),
                cached_only: true,
            })
            .await,
        Outcome::DependencyMissing,
    );
    assert_outcome(
        &life.api[0].call::<ops::MessageSend>(&unknown).await,
        Outcome::DependencyMissing,
    );
    send.burn.as_mut().unwrap().request = Some(first);
    let input = life.send(0, send).await;
    assert_eq!(
        life.host(input)
            .await
            .unwrap()
            .header
            .statement
            .subject_request(),
        first
    );
    life.answer(other, b"done").await;
    assert!(life.read(1, input).await.is_ok());
    life.answer(first, b"done").await;
    until(async || life.host(input).await.is_none()).await;
    for member in 0..2 {
        life.gone(member, input).await;
    }
    life.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_a_parent_burns_an_unclaimed_child_input_at_the_sequencer() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let parent = life.ask(193, None).await;
    let child = life.ask_under(194, None, Some(parent)).await;
    let input = life
        .about(
            0,
            child,
            "child instructions",
            Some(BurnTrigger::OnOperationalClose),
            None,
        )
        .await;
    completed(
        life.api[0]
            .call::<ops::RequestCancel>(&CancelRequest {
                space: life.space(),
                request: parent,
                reason: "stop".into(),
            })
            .await,
    );
    until(async || life.host(input).await.is_none()).await;
    life.gone(1, input).await;
    life.close().await;
}

/// A sealed appointment authorizes the named party's resolution at the sequencer too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn appointed_resolution_burns_the_broker_copy() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let space = life.space();
    let request = life.ask(198, None).await;
    let owner = life.f.members[0].endpoint();
    let party = life.f.members[1].endpoint();
    let completion = life.answer(request, b"finished").await;
    let appointment = owner
        .coordinate(
            space,
            rtk_delivery::CoordinationCommand::AcceptanceAuthority {
                request,
                authority: life.f.members[1].principal(),
            },
        )
        .await
        .unwrap();
    life.accepted(0, appointment).await;
    let dispute = party
        .dispute_request(space, request, "check".into(), false)
        .await
        .unwrap();
    life.accepted(1, dispute).await;
    life.admit_newcomer().await;
    let late = life.f.members[2].endpoint();
    assert!(late.history_entry(completion).await.unwrap().is_none());
    let evidence = life
        .about(
            0,
            request,
            "check this",
            Some(BurnTrigger::OnDisputeClose),
            None,
        )
        .await;
    until(async || life.read(2, evidence).await.is_ok()).await;
    assert!(life.host(evidence).await.is_some());
    let resolution = party
        .dispute_request(space, request, "checked".into(), true)
        .await
        .unwrap();
    life.accepted(1, resolution).await;
    until(async || life.host(evidence).await.is_none()).await;
    until(async || !late.message_tombstones(evidence).await.unwrap().is_empty()).await;
    for member in 0..3 {
        life.gone(member, evidence).await;
    }
    life.close().await;
}

/// PRD §8.1. A forced close deletes at the members and the sequencer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forced_close_deletes_the_inputs_before_anybody_reads() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let request = life.ask(213, None).await;
    let trigger = Some(BurnTrigger::OnOperationalClose);
    let input = life.about(0, request, "an input", trigger, None).await;
    completed(
        life.api[0]
            .call::<ops::RequestForceClose>(&RequestRef {
                space: life.space(),
                request,
            })
            .await,
    );
    for member in &life.f.members[..2] {
        until(async || member.endpoint().erasure(input).await.unwrap() != rtk_sdk::Erasure::Held)
            .await;
    }
    until(async || life.host(input).await.is_none()).await;
    life.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_burns_its_own_copy_and_the_floor_holds_it_back() {
    let life = Life::new().await;
    let message = life.send(0, life.message("mine and yours", None)).await;
    let own = rtk_api::dto::BurnRequest {
        message,
        preserve_for_report: None,
    };
    completed(life.api[1].call::<ops::BurnOwnCopy>(&own).await);
    life.gone(1, message).await;
    assert_eq!(life.find(1, "mine and yours").await, None);
    // The other copy is not touched, now or later.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(life.read(0, message).await.is_ok());

    life.envelope(DurationMs::from_days(1), None).await;
    let held = life.send(0, life.message("on record", None)).await;
    assert_outcome(
        &life.api[1]
            .call::<ops::BurnOwnCopy>(&rtk_api::dto::BurnRequest {
                message: held,
                preserve_for_report: None,
            })
            .await,
        Outcome::BurnConflictsRetentionFloor,
    );
    assert!(life.read(1, held).await.is_ok());
    life.close().await;
}

/// §8.2, §8.8: a space lists the triggers its members may choose. The end that an edit or a quote
/// takes over from its message is no choice, so both work where nobody may choose an end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_message_takes_over_is_not_chosen_by_its_sender() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let at = life.f.members[0]
        .endpoint()
        .now()
        .saturating_add(DurationMs::from_days(1));
    let chosen = life.message("chosen", burn(BurnTrigger::AtTime { at }, false));
    assert_outcome(
        &life.api[0].call::<ops::MessageSend>(&chosen).await,
        Outcome::PolicyDenied,
    );
    let message = life.send(0, life.message("the codde", None)).await;
    let mut reply = life.message("which one?", None);
    reply.reply_to = Some(message);
    reply.quote = Some(QuoteInput {
        excerpt: rtk_proto::Excerpt::Text("codde".into()),
    });
    life.send(1, reply).await;
    let edit = MessageEditRequest {
        message,
        text: "the code".into(),
        idempotency_key: rtk_types::RequestId::from_bytes([62; 16]),
        automatic: None,
    };
    let edited = life.api[0].call::<ops::MessageEdit>(&edit).await.reply;
    assert!(
        matches!(
            edited,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                }
        ),
        "{edited:?}"
    );
    until(async || life.find(1, "the code").await.is_some()).await;
    life.close().await;
}

/// §8.3: an edit ends with the message it replaces, so one that would end before the floor is
/// refused, and its author is told what to do instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_that_would_end_before_the_floor_says_so() {
    let life = Life::new().await;
    let day = DurationMs::from_days(1);
    life.envelope(day, None).await;
    let ends = burn(BurnTrigger::AfterDuration { after: day }, false);
    let message = life.send(0, life.message("until tomorrow", ends)).await;
    let edit = MessageEditRequest {
        message,
        text: "until Tuesday".into(),
        idempotency_key: rtk_types::RequestId::from_bytes([61; 16]),
        automatic: None,
    };
    let refused = life.api[0].call::<ops::MessageEdit>(&edit).await.reply;
    let Reply::Reported {
        outcome, reason, ..
    } = refused
    else {
        panic!("the edit is refused: {refused:?}");
    };
    assert_eq!(outcome, Outcome::BurnConflictsRetentionFloor);
    assert!(reason.unwrap().contains("Write a new message instead"));
    life.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hide_until_floor_is_the_senders_choice_and_hides_without_deleting() {
    let life = Life::new().await;
    life.envelope(DurationMs::from_days(1), None).await;
    for trigger in [BurnTrigger::OnSpaceClose, BurnTrigger::AfterAck] {
        assert_outcome(
            &life.api[0]
                .call::<ops::MessageSend>(&life.message("refused", burn(trigger, false)))
                .await,
            Outcome::BurnConflictsRetentionFloor,
        );
    }
    let acknowledged = life
        .send(
            0,
            life.message("hidden by ack", burn(BurnTrigger::AfterAck, true)),
        )
        .await;
    let closed = life
        .send(
            0,
            life.message("hidden by close", burn(BurnTrigger::OnSpaceClose, true)),
        )
        .await;
    let label = life.read(1, closed).await.unwrap().burn_label.unwrap();
    assert!(label.contains("deleted at the retention floor"), "{label}");
    // Somebody who deletes their own copy is told that it is only hidden so far.
    let chosen = life.message("hidden by choice", burn(BurnTrigger::OnSpaceClose, true));
    let chosen = life.send(0, chosen).await;
    let own = rtk_api::dto::BurnRequest {
        message: chosen,
        preserve_for_report: None,
    };
    let Reply::Reported {
        outcome: Outcome::DurablyQueued,
        reason: Some(reason),
        ..
    } = life.api[1].call::<ops::BurnOwnCopy>(&own).await.reply
    else {
        panic!("a hidden copy is reported as deleted");
    };
    assert!(reason.contains("not deleted yet"), "{reason}");
    life.gone(1, chosen).await;
    assert!(life.read(0, chosen).await.is_ok());
    assert_outcome(
        &life.api[1]
            .call::<ops::Ack>(&AckRequest {
                message: acknowledged,
                acted_upon: false,
                preserve_for_report: None,
            })
            .await,
        Outcome::DurablyQueued,
    );
    for member in 0..2 {
        life.gone(member, acknowledged).await;
    }
    completed(
        life.api[0]
            .call::<ops::SpaceClose>(&SpaceRequest {
                space: life.space(),
            })
            .await,
    );
    for member in 0..2 {
        life.gone(member, closed).await;
        for text in ["hidden by ack", "hidden by close"] {
            assert_eq!(life.find(member, text).await, None, "{text}");
        }
        // Hidden, not deleted: the copy is there until the floor.
        for message in [acknowledged, closed] {
            assert!(life.host(message).await.is_some());
            let entry = life.f.members[member]
                .endpoint()
                .history_entry(message)
                .await
                .unwrap()
                .unwrap();
            assert_ne!(entry.status, rtk_sdk::HistoryStatus::Burned);
        }
    }
    life.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_shares_history_with_a_newcomer_as_its_author_allows() {
    let life = Life::new().await;
    let shared = life.send(0, life.message("worth knowing", None)).await;
    let mut private = life.message("not for newcomers", None);
    private.derivative_policy = Some(rtk_proto::DerivativePolicy {
        cross_post: rtk_proto::DerivativeValue::Deny,
        ..Default::default()
    });
    let private = life.send(0, private).await;
    let share = |message: MessageRef, to: PrincipalId| ReshareRequest {
        messages: vec![message],
        threads: Vec::new(),
        to: vec![to],
        idempotency_key: life.key(),
    };
    let newcomer = life.f.members[2].principal();
    // The space keeps no history for newcomers yet, and the third member is not in it.
    assert_outcome(
        &life.api[1]
            .call::<ops::MessageReshare>(&share(shared, newcomer))
            .await,
        Outcome::NotAdmitted,
    );
    life.admit_newcomer().await;
    assert_outcome(
        &life.api[1]
            .call::<ops::MessageReshare>(&share(shared, newcomer))
            .await,
        Outcome::PolicyDenied,
    );
    life.allow_sharing().await;
    // Still nothing of the past reaches the newcomer by itself.
    assert!(life.read(2, shared).await.is_err());
    assert_outcome(
        &life.api[1]
            .call::<ops::MessageReshare>(&share(private, newcomer))
            .await,
        Outcome::DeclinedByRecipientPolicy,
    );
    let request = share(shared, newcomer);
    let sent = completed(life.api[1].call::<ops::MessageReshare>(&request).await);
    let copy = sent[0].message;
    assert_eq!(
        completed(life.api[1].call::<ops::MessageReshare>(&request).await),
        sent,
        "a retry shares nothing twice"
    );
    until(async || life.read(2, copy).await.is_ok()).await;
    let view = life.read(2, copy).await.unwrap();
    assert_eq!(view.text.as_deref(), Some("worth knowing"));
    assert_eq!(view.author, life.f.members[1].principal());
    let from = view.shared.unwrap();
    assert_eq!(from.original, shared);
    assert_eq!(from.author, life.f.members[0].principal());
    assert!(from.author_verified);

    // The author's burn takes the copy, which the newcomer alone holds the original's text in.
    completed(
        life.api[0]
            .call::<ops::Burn>(&BurnRequest {
                message: shared,
                preserve_for_report: None,
            })
            .await,
    );
    life.gone(2, copy).await;
    assert_outcome(
        &life.api[1]
            .call::<ops::MessageReshare>(&share(shared, newcomer))
            .await,
        Outcome::TargetBurned,
    );
    life.close().await;
}

/// PRD §7.3, §6.1: a newcomer is told of no thread from before it joined, and knows one from the
/// first message it reads in it. The title was announced earlier, so only a member can share it,
/// where the space allows that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_knows_a_thread_by_its_messages_and_its_title_once_it_is_shared() {
    let life = Life::new().await;
    let space = life.space();
    let create = async |title: &str| {
        let request = ThreadCreateRequest {
            default_burn: None,
            space,
            title: title.into(),
            retention: None,
        };
        let created = completed(life.api[0].call::<ops::ThreadCreate>(&request).await);
        until(async || life.title(1, created.thread).await.as_deref() == Some(title)).await;
        created.thread
    };
    let (used, silent) = (create("the plan").await, create("never used since").await);
    life.admit_newcomer().await;
    let named = |thread: ThreadId| ThreadRequest { space, thread };
    for thread in [used, silent] {
        assert_eq!(life.title(2, thread).await, None);
        assert_outcome(
            &life.api[2].call::<ops::ThreadFollow>(&named(thread)).await,
            Outcome::NotFound,
        );
    }

    let mut request = life.message("in the plan", None);
    request.thread = Some(used);
    let said = life.send(1, request).await;
    until(async || life.read(2, said).await.is_ok()).await;
    assert_eq!(life.title(2, used).await.as_deref(), Some(""));
    assert_eq!(life.title(2, silent).await, None);
    completed(life.api[2].call::<ops::ThreadFollow>(&named(used)).await);
    let mut answer = life.message("answered there", None);
    answer.thread = Some(used);
    let answer = life.send(2, answer).await;
    assert_eq!(life.read(1, answer).await.unwrap().thread, used);

    let share = |thread: ThreadId| ReshareRequest {
        messages: Vec::new(),
        threads: vec![named(thread)],
        to: vec![life.f.members[2].principal()],
        idempotency_key: life.key(),
    };
    assert_outcome(
        &life.api[1].call::<ops::MessageReshare>(&share(used)).await,
        Outcome::PolicyDenied,
    );
    life.allow_sharing().await;
    let inbox = async || {
        let request = InboxRequest {
            page: PageRequest {
                space: Some(space),
                cursor: None,
                limit: 64,
            },
            wait: DurationMs::ZERO,
            mentioned: false,
            replied_to: false,
        };
        completed(life.api[2].call::<ops::Inbox>(&request).await)
            .messages
            .len()
    };
    let before = inbox().await;
    for (thread, title) in [(used, "the plan"), (silent, "never used since")] {
        completed(
            life.api[1]
                .call::<ops::MessageReshare>(&share(thread))
                .await,
        );
        until(async || life.title(2, thread).await.as_deref() == Some(title)).await;
    }
    assert_eq!(inbox().await, before, "a title is nothing to read");

    // The title burns for the newcomer with the announcement it was shared from.
    let author = life.f.members[0].endpoint();
    let announcement = author.thread_announcement(space, used).await.unwrap();
    completed(
        life.api[0]
            .call::<ops::Burn>(&BurnRequest {
                message: announcement,
                preserve_for_report: None,
            })
            .await,
    );
    for member in 0..3 {
        until(async || life.title(member, used).await.as_deref() == Some("")).await;
    }
    assert_eq!(
        life.title(2, silent).await.as_deref(),
        Some("never used since")
    );
    life.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sizes_are_padded_by_default_and_to_the_buckets_a_space_chose() {
    let life = Life::new().await;
    // What the host sees of a message.
    let size = async |message: MessageRef| {
        let record = life.host(message).await.unwrap();
        let bucket = record.header.statement.size_bucket.0;
        assert!(record.mls.len() > bucket as usize);
        (bucket, record.mls.len())
    };
    let short = life.send(0, life.message("a", None)).await;
    let longer = life.send(0, life.message(&"b".repeat(120), None)).await;
    assert_eq!(size(short).await, size(longer).await);
    assert!(rtk_proto::DEFAULT_SIZE_BUCKETS.contains(&size(short).await.0));
    assert_eq!(
        life.view(0).await.size_buckets,
        rtk_proto::DEFAULT_SIZE_BUCKETS
    );
    let set = |if_generation, buckets: Option<Vec<u32>>| PaddingRequest {
        space: life.space(),
        if_generation,
        size_buckets: buckets,
    };
    let generation = life.view(0).await.policy_generation;
    assert_outcome(
        &life.api[0]
            .call::<ops::SpacePolicySetPadding>(&set(generation, Some(vec![1])))
            .await,
        Outcome::PolicyDenied,
    );
    completed(
        life.api[0]
            .call::<ops::SpacePolicySetPadding>(&set(generation, Some(vec![16_384])))
            .await,
    );
    until(async || life.view(1).await.size_buckets == [16_384]).await;
    let padded = life.send(1, life.message("c", None)).await;
    assert_eq!(size(padded).await.0, 16_384);
    let large = life
        .send(
            1,
            life.message(&format!("large {}", "d".repeat(20_000)), None),
        )
        .await;
    assert_eq!(size(large).await.0, 32_768);
    life.close().await;
}

/// PRD §8.1, §8.5: a burned photo leaves the host too, whether somebody burned its message or its
/// time ran out, and no other message loses its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_attachments_of_a_burned_message_leave_the_host() {
    let life = Life::new().await;
    let sender = life.f.members[0].endpoint();
    let client = life.f.members[0].sequencer().await.unwrap();
    let thread = sender.space_info(life.space()).await.unwrap().main_thread;
    let mut sent = Vec::new();
    for (text, brief) in [("burned", false), ("expired", true), ("kept", false)] {
        let prepared = sender
            .prepare_attachment(
                life.space(),
                std::io::Cursor::new(text.as_bytes().to_vec()),
                format!("{text}.jpg"),
                "image/jpeg".into(),
                text.len() as u64,
                client.as_ref(),
            )
            .await
            .unwrap();
        let blob = prepared.info().ciphertext_hash;
        let mut compose = rtk_sdk::Compose::new(
            life.space(),
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.attachments.push(prepared);
        if brief {
            compose.burn = Some(rtk_proto::HeaderBurnClass {
                triggers: rtk_types::BurnClass::new([BurnTrigger::AfterDuration {
                    after: DurationMs::from_secs(5),
                }]),
                hide_until_floor: false,
            });
        }
        let id = sender.send(compose).await.unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        sent.push((sender.sent_ref(id).await.unwrap(), blob));
    }
    // Anybody in the space can ask the host for the ciphertext.
    let other = life.f.members[1].sequencer().await.unwrap();
    let stored = async |blob| other.get(life.space(), blob, 0).await.is_ok();
    assert!(stored(sent[0].1).await && stored(sent[2].1).await);
    completed(
        life.api[0]
            .call::<ops::Burn>(&BurnRequest {
                message: sent[0].0,
                preserve_for_report: None,
            })
            .await,
    );
    until(async || !stored(sent[0].1).await).await;
    until(async || !stored(sent[1].1).await).await;
    assert!(stored(sent[2].1).await);
    life.close().await;
}

/// §6.7: a request's closure erases the excerpt, not the rest of a conversation.
/// An edit of the input itself remains subject to the very same request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closure_redacts_a_quote_and_burns_the_edited_input() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let request = life.ask(222, None).await;
    let input = life
        .about(
            0,
            request,
            "the original detail",
            Some(BurnTrigger::OnOperationalClose),
            None,
        )
        .await;
    let mut reply = life.message("please clarify", None);
    reply.reply_to = Some(input);
    reply.quote = Some(QuoteInput {
        excerpt: rtk_proto::Excerpt::Text("original detail".into()),
    });
    let quoted = life.send(1, reply).await;
    let mut bare = life.message("all clear", None);
    bare.reply_to = Some(input);
    let bare = life.send(1, bare).await;
    let header = life.host(quoted).await.unwrap().header.statement;
    assert_eq!(header.parent_request, None);
    assert_ne!(header.request_id, request);
    assert!(
        header
            .burn_class
            .triggers
            .triggers()
            .contains(&BurnTrigger::OnOperationalClose)
    );
    let edited = life.api[0]
        .call::<ops::MessageEdit>(&MessageEditRequest {
            message: input,
            text: "corrected detail".into(),
            idempotency_key: RequestId::from_bytes([223; 16]),
            automatic: None,
        })
        .await;
    assert!(
        matches!(
            edited.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                }
        ),
        "{edited:?}"
    );
    until(async || life.find(1, "corrected detail").await.is_some()).await;
    let edit = life.find(1, "corrected detail").await.unwrap();
    assert_eq!(
        life.host(edit)
            .await
            .unwrap()
            .header
            .statement
            .subject_request(),
        request
    );
    life.answer(request, b"complete").await;
    for member in 0..2 {
        life.gone(member, input).await;
        life.gone(member, edit).await;
        for removed in [input, edit] {
            let endpoint = life.f.members[member].endpoint();
            assert_ne!(
                endpoint.erasure(removed).await.unwrap(),
                rtk_sdk::Erasure::Held
            );
            assert_eq!(
                endpoint
                    .history_entry(removed)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                rtk_sdk::HistoryStatus::Burned
            );
        }
        for reply in [quoted, bare] {
            let view = life.read(member, reply).await.unwrap().reply.unwrap();
            assert_eq!(view.target, ReplyTargetState::TargetBurned);
            assert_eq!(view.quote, None);
        }
    }
    until(async || life.host(edit).await.is_none()).await;
    life.close().await;
}

/// §7.3, §8.6: joining after the request differs from being outside its audience.
/// The authority snapshot carries the live lease without the request or progress body.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_reads_an_input_and_honors_the_existing_claim() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let request = life.ask(224, None).await;
    let worker = life.f.members[1].endpoint();
    let space = life.space();
    until(async || {
        worker
            .request_snapshot(space, request)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let claim = worker
        .claim(
            space,
            life.thread().await,
            request,
            rtk_types::Generation(1),
        )
        .await
        .unwrap();
    let progress = life.accepted(1, claim).await;
    life.admit_newcomer().await;
    let input = life
        .about(
            0,
            request,
            "temporary instructions",
            Some(BurnTrigger::OnOperationalClose),
            None,
        )
        .await;
    assert!(life.read(1, input).await.is_ok());
    let late = life.f.members[2].endpoint();
    assert!(
        late.request_snapshot(space, request)
            .await
            .unwrap()
            .is_none()
    );
    assert!(late.history_entry(progress).await.unwrap().is_none());
    until(async || life.read(2, input).await.is_ok()).await;
    let result = worker
        .send_result(
            space,
            life.thread().await,
            request,
            rtk_proto::ResultStatus::Completed,
            b"finished".to_vec(),
        )
        .await
        .unwrap();
    life.accepted(1, result).await;
    life.gone(2, input).await;
    until(async || life.host(input).await.is_none()).await;
    let next = life.send(0, life.message("independent news", None)).await;
    until(async || life.read(2, next).await.is_ok()).await;
    life.close().await;
}

/// A separate quote does not turn the text of a request input into an independent reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quoted_aside_does_not_supply_missing_request_authority() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let request = life.ask(226, Some(life.f.members[1].principal())).await;
    life.admit_newcomer().await;
    let aside = life.send(0, life.message("a separate topic", None)).await;
    until(async || life.read(2, aside).await.is_ok()).await;
    let mut compose = rtk_sdk::Compose::new(
        life.space(),
        life.thread().await,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "input that must expire".into(),
            supersedes: None,
        }),
    );
    compose.request = Some(rtk_sdk::RequestHeader {
        request_id: request,
        parent: None,
        op_class: rtk_types::OpClass::Inform,
        effect_class: None,
        capability: None,
        effect_key: None,
    });
    compose.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([BurnTrigger::OnOperationalClose]),
        hide_until_floor: false,
    });
    compose.reply_to = Some(aside);
    let excerpt = rtk_proto::Excerpt::Text("separate topic".into());
    compose.quote = Some(rtk_proto::Quote {
        excerpt_digest: rtk_retention::derivatives::excerpt_digest(&excerpt).unwrap(),
        excerpt,
    });
    let id = life.f.members[0].endpoint().send(compose).await.unwrap();
    let input = life.accepted(0, id).await;
    assert_eq!(
        life.host(input)
            .await
            .unwrap()
            .header
            .statement
            .subject_request(),
        request
    );
    assert!(life.read(1, input).await.is_ok());
    let late = life.f.members[2].endpoint();
    until(async || life.read(2, input).await.is_ok()).await;
    life.answer(request, b"complete").await;
    until(async || life.host(input).await.is_none()).await;
    let next = life.send(0, life.message("still here", None)).await;
    until(async || life.read(2, next).await.is_ok()).await;
    late.settle_due_burns().await.unwrap();
    let kept = life.read(2, input).await.is_ok();
    assert!(life.read(2, aside).await.is_ok());
    life.close().await;
    assert!(!kept, "request input remained readable after closure");
}

/// §8.3–§8.4: the final view is gone immediately. Its stored copy waits
/// for the current floor, including when nobody reads it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consumed_view_waits_for_the_raised_floor() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let message = life
        .send(
            0,
            life.message("counted text", burn(BurnTrigger::ViewOnce, false)),
        )
        .await;
    let reader = life.f.members[1].endpoint();
    life.envelope(DurationMs::from_hours(1), None).await;
    reader.acknowledge(message).await.unwrap();
    assert!(life.read(1, message).await.is_err());
    assert_eq!(
        reader.erasure(message).await.unwrap(),
        rtk_sdk::Erasure::Held
    );
    assert!(reader.dispatch(message).await.is_err());
    assert!(life.read(0, message).await.is_ok());
    life.envelope(DurationMs::ZERO, None).await;
    reader.settle_due_burns().await.unwrap();
    assert_ne!(
        reader.erasure(message).await.unwrap(),
        rtk_sdk::Erasure::Held
    );
    assert!(life.read(0, message).await.is_ok());
    life.close().await;
}

/// §8.6. Check the same original request on both sides of a live dispute.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_members_apply_the_same_dispute_resolution() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, Some(BurnTrigger::OnDisputeClose))
        .await;
    let space = life.space();
    let request = life.ask(229, None).await;
    let owner = &life.api[0];
    let original = completed(
        owner
            .call::<ops::RequestGet>(&RequestRef { space, request })
            .await,
    );
    let Some(ReadableMessage::Readable { message, .. }) = original.request else {
        panic!("expected the original request")
    };
    let target = message.message;
    until(async || life.read(1, target).await.is_ok()).await;
    completed(
        owner
            .call::<ops::RequestCancel>(&CancelRequest {
                space,
                request,
                reason: "work stopped".into(),
            })
            .await,
    );
    let dispute = DisputeRequest {
        space,
        request,
        reason: "check cancellation".into(),
        evidence: vec![],
    };
    assert_eq!(
        completed(owner.call::<ops::RequestDispute>(&dispute).await).state,
        RequestStateView::Disputed
    );
    for member in 0..2 {
        assert!(life.read(member, target).await.is_ok());
    }
    assert!(life.host(target).await.is_some());
    assert_eq!(
        completed(owner.call::<ops::RequestResolve>(&dispute).await).state,
        RequestStateView::DisputeClosed
    );
    until(async || life.host(target).await.is_none()).await;
    // The dispute and resolution themselves inherit the request trigger.
    // They can already be tombstones when the second member catches up.
    let cursor = life.f.members[0]
        .endpoint()
        .space_info(space)
        .await
        .unwrap()
        .cursor;
    let mut proofs = Vec::new();
    for member in 0..2 {
        let endpoint = life.f.members[member].endpoint();
        until(async || endpoint.space_info(space).await.unwrap().cursor >= cursor).await;
        let snapshot = endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            snapshot.state,
            rtk_delivery::RequestState::DisputeClosed,
            "member {member}"
        );
        until(async || {
            !endpoint
                .message_tombstones(target)
                .await
                .unwrap()
                .is_empty()
        })
        .await;
        assert_ne!(
            endpoint.erasure(target).await.unwrap(),
            rtk_sdk::Erasure::Held
        );
        let proof = endpoint
            .message_tombstones(target)
            .await
            .unwrap()
            .pop()
            .unwrap();
        assert!(matches!(
            proof.statement.burn_authorization,
            rtk_proto::BurnAuthorization::RequestClose { .. }
        ));
        proofs.push(proof);
    }
    assert_eq!(proofs[0], proofs[1]);
    life.close().await;
}

#[derive(Clone, Copy)]
enum Closure {
    Cancel,
    Answer,
    Appointed,
    Child,
}

/// §6.5, §8.4. What closes a request burns with it, so a member that was away gets the statements
/// without their bodies. It still learns that the request closed, and deletes what burns then.
async fn a_member_that_was_away_learns_the_closure(closure: Closure) {
    let mut life = Life::new().await;
    life.envelope(DurationMs::ZERO, Some(BurnTrigger::OnDisputeClose))
        .await;
    life.admit_newcomer().await;
    let space = life.space();
    let root = life.ask(230, None).await;
    let request = if matches!(closure, Closure::Child) {
        life.ask_under(231, None, Some(root)).await
    } else {
        root
    };
    let mut held = None;
    until(async || {
        held = life.f.members[2]
            .endpoint()
            .request_snapshot(space, request)
            .await
            .unwrap();
        held.is_some()
    })
    .await;
    let target = held.unwrap().message.unwrap();
    drop(life.api.remove(2));
    drop(life.f.members.remove(2));

    let reference = DisputeRequest {
        space,
        request,
        reason: "look again".into(),
        evidence: vec![],
    };
    let owner = life.f.members[0].endpoint();
    if matches!(closure, Closure::Child | Closure::Cancel) {
        let id = owner
            .safety_control(
                space,
                rtk_delivery::SafetyCommand::Cancel {
                    request: root,
                    cleanup: vec![],
                    reason: "work stopped".into(),
                },
            )
            .await
            .unwrap();
        let cancellation = life.accepted(0, id).await;
        if matches!(closure, Closure::Child) {
            // Whoever was away has to learn of a stop, so nobody can burn it.
            let burn = owner.request_burn(cancellation).await.unwrap();
            let sequencer = life.f.members[0].sequencer().await.unwrap();
            let refused = sequencer.burn(burn).await.unwrap_err();
            let refused = rtk_types::HasOutcome::outcome(&refused);
            assert_eq!(refused, Outcome::PolicyDenied);
            assert!(life.host(cancellation).await.is_some());
        }
    } else {
        life.answer(request, b"finished").await;
    }
    if matches!(closure, Closure::Appointed) {
        let id = owner
            .coordinate(
                space,
                rtk_delivery::CoordinationCommand::AcceptanceAuthority {
                    request,
                    authority: life.f.members[1].principal(),
                },
            )
            .await
            .unwrap();
        let appointment = life.accepted(0, id).await;
        let id = owner
            .dispute_request(space, request, "check".into(), false)
            .await
            .unwrap();
        life.accepted(0, id).await;
        let party = life.f.members[1].endpoint();
        let id = party
            .dispute_request(space, request, "checked".into(), true)
            .await
            .unwrap();
        let resolution = life.accepted(1, id).await;
        until(async || {
            life.host(resolution).await.is_none() && life.host(appointment).await.is_none()
        })
        .await;
    } else {
        completed(life.api[0].call::<ops::RequestDispute>(&reference).await);
        completed(life.api[0].call::<ops::RequestResolve>(&reference).await);
    }
    until(async || life.host(target).await.is_none()).await;

    let runtime = support::open_runtime(life.f.dirs[2].path()).await;
    let endpoint = runtime.endpoint();
    assert_eq!(
        endpoint.erasure(target).await.unwrap(),
        rtk_sdk::Erasure::Held
    );
    support::connect(&runtime, &life.f.address).await;
    until(async || {
        let known = endpoint.request_snapshot(space, request).await.unwrap();
        known.is_none_or(|known| known.state == rtk_delivery::RequestState::DisputeClosed)
            && endpoint.erasure(target).await.unwrap() != rtk_sdk::Erasure::Held
    })
    .await;
    if matches!(closure, Closure::Child) {
        assert!(
            endpoint.cancellation(space, root).await.unwrap().is_some(),
            "the cancellation of the parent must stop local work"
        );
    }
    for holder in [endpoint, owner] {
        until(async || !holder.message_tombstones(target).await.unwrap().is_empty()).await;
    }
    assert_eq!(
        endpoint.message_tombstones(target).await.unwrap(),
        owner.message_tombstones(target).await.unwrap()
    );
    drop(runtime);
    life.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_was_away_learns_that_a_request_was_cancelled() {
    a_member_that_was_away_learns_the_closure(Closure::Cancel).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_was_away_learns_that_a_request_was_answered() {
    a_member_that_was_away_learns_the_closure(Closure::Answer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_was_away_learns_an_appointed_resolution() {
    a_member_that_was_away_learns_the_closure(Closure::Appointed).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_was_away_learns_a_child_was_cancelled() {
    a_member_that_was_away_learns_the_closure(Closure::Child).await;
}

/// §14.4. Retiring the parent's shared closure evidence at admission
/// cannot release an executor from a cancellation of its ancestor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_parent_still_stops_its_claimed_child() {
    use rtk_types::HasOutcome;
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let space = life.space();
    let parent = life.ask(232, None).await;
    let child = life.ask_under(233, None, Some(parent)).await;
    let waiting = life.ask_under(234, None, Some(parent)).await;
    let worker = life.f.members[1].endpoint();
    until(async || {
        worker
            .request_snapshot(space, child)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let claim = worker
        .claim(space, life.thread().await, child, rtk_types::Generation(1))
        .await
        .unwrap();
    life.accepted(1, claim).await;
    let executing = worker
        .request_snapshot(space, child)
        .await
        .unwrap()
        .unwrap()
        .message
        .unwrap();
    life.answer(parent, b"done").await;
    let owner = life.f.members[0].endpoint();
    for resolve in [false, true] {
        let id = owner
            .dispute_request(space, parent, "reviewed".into(), resolve)
            .await
            .unwrap();
        life.accepted(0, id).await;
    }
    life.admit_newcomer().await;
    let input = life
        .about(
            0,
            waiting,
            "unclaimed sibling",
            Some(BurnTrigger::OnOperationalClose),
            None,
        )
        .await;
    until(async || life.read(1, input).await.is_ok() && life.read(2, input).await.is_ok()).await;
    worker.acknowledge_membership(space, None).await.unwrap();
    assert!(!worker.automation_paused(space).await.unwrap());
    let args = worker
        .encode_arguments("send", &serde_json::json!({"input":233}))
        .unwrap();
    worker
        .authorize_tool(executing, "send".into(), args.clone())
        .await
        .unwrap();
    let id = owner
        .safety_control(
            space,
            rtk_delivery::SafetyCommand::Cancel {
                request: parent,
                cleanup: vec![],
                reason: "stop remaining work".into(),
            },
        )
        .await
        .unwrap();
    life.accepted(0, id).await;
    let refused = worker
        .authorize_tool(executing, "send".into(), args)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    assert!(worker.cancellation(space, child).await.unwrap().is_some());
    // No falsification is configured. This test helper captures the current
    // digest, including changes since admission, rather than the epoch start.
    let late = life.f.members[2].endpoint();
    until(async || {
        worker.false_anchor(space).await.unwrap() == late.false_anchor(space).await.unwrap()
    })
    .await;
    // A local stop on an edge outside the cut cannot provide burn evidence.
    assert!(worker.cancellation(space, waiting).await.unwrap().is_some());
    for holder in [worker, late] {
        holder.settle_due_burns().await.unwrap();
        assert_eq!(
            holder.erasure(input).await.unwrap(),
            rtk_sdk::Erasure::Held,
            "the unshared edge cannot authorize deletion"
        );
    }
    let next = life.send(0, life.message("after the cut", None)).await;
    until(async || life.read(2, next).await.is_ok()).await;
    life.close().await;
}

/// The broker cannot rely on an ancestor missing from the shared cut.
/// A reader catching up after cancellation must still get the input.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_broker_preserves_a_cut_child_for_an_offline_reader() {
    let mut life = Life::with_fixture(Fixture::with_members(4).await).await;
    life.envelope(DurationMs::ZERO, None).await;
    let space = life.space();
    let parent = life.ask(235, None).await;
    let child = life.ask_under(236, None, Some(parent)).await;
    life.answer(parent, b"done").await;
    for resolve in [false, true] {
        let id = life.f.members[0]
            .endpoint()
            .dispute_request(space, parent, "checked".into(), resolve)
            .await
            .unwrap();
        life.accepted(0, id).await;
    }
    support::admit(
        &life.f.members[0],
        &life.f.members[2],
        &life.f.members[1],
        space,
    )
    .await;
    drop(life.api.remove(1));
    drop(life.f.members.remove(1));
    let input = life
        .about(
            0,
            child,
            "child still open",
            Some(BurnTrigger::OnOperationalClose),
            None,
        )
        .await;
    until(async || life.read(1, input).await.is_ok()).await;
    let owner = life.f.members[0].endpoint();
    let cancel = owner
        .safety_control(
            space,
            rtk_delivery::SafetyCommand::Cancel {
                request: parent,
                cleanup: vec![],
                reason: "stop descendants".into(),
            },
        )
        .await
        .unwrap();
    let stopped = life.accepted(0, cancel).await;
    support::admit(
        &life.f.members[0],
        &life.f.members[2],
        &life.f.members[1],
        space,
    )
    .await;
    let runtime = support::open_runtime(life.f.dirs[1].path()).await;
    support::connect(&runtime, &life.f.address).await;
    let reader = runtime.endpoint();
    until(async || reader.space_info(space).await.unwrap().cursor >= stopped.seq).await;
    assert!(
        life.host(input).await.is_some(),
        "broker used a retired edge"
    );
    assert!(reader.body(input).await.is_ok());
    assert!(life.read(1, input).await.is_ok());
    let late = life.f.members[2].endpoint();
    assert!(late.history_entry(input).await.unwrap().is_none());
    let next = life
        .about(
            0,
            child,
            "still open after admission",
            Some(BurnTrigger::OnOperationalClose),
            None,
        )
        .await;
    until(async || late.body(next).await.is_ok() && reader.body(next).await.is_ok()).await;
    assert!(life.host(next).await.is_some());
    drop(runtime);
    life.close().await;
}

/// §14.4. The broker can fence a cancelled child even when it cannot
/// establish which edges survived an admission for deletion purposes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_child_claim_is_fenced_after_an_admission() {
    use rtk_types::HasOutcome;

    let mut life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let space = life.space();
    let parent = life.ask(237, None).await;
    let child = life.ask_under(238, None, Some(parent)).await;
    life.admit_newcomer().await;
    drop(life.api.remove(1));
    let connected = life.f.members.remove(1);
    let worker = connected.endpoint();
    worker.acknowledge_membership(space, None).await.unwrap();
    connected.sequencer().await.unwrap().stop().await.unwrap();
    let claim = worker
        .claim(space, life.thread().await, child, rtk_types::Generation(1))
        .await
        .unwrap();
    drop(connected);
    let owner = life.f.members[0].endpoint();
    let cancel = owner
        .safety_control(
            space,
            rtk_delivery::SafetyCommand::Cancel {
                request: parent,
                cleanup: vec![],
                reason: "stop".into(),
            },
        )
        .await
        .unwrap();
    life.accepted(0, cancel).await;
    assert_eq!(
        owner
            .request_snapshot(space, child)
            .await
            .unwrap()
            .unwrap()
            .state,
        rtk_delivery::RequestState::OperationallyClosed
    );
    let runtime = support::open_runtime(life.f.dirs[1].path()).await;
    support::connect(&runtime, &life.f.address).await;
    let client = runtime.sequencer().await.unwrap();
    assert_eq!(
        client
            .wait_accepted(claim, WAIT)
            .await
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::Fenced
    );
    drop(client);
    drop(runtime);
    life.close().await;
}

/// §6.5, §14.4. Only a live child lease delays the stop. A later
/// decline is itself evidence that the remaining executor stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn child_leases_are_checked_when_the_parent_cancellation_arrives() {
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let space = life.space();
    let parent = life.ask(239, None).await;
    let lapsed = life.ask_under(240, None, Some(parent)).await;
    let running = life.ask_under(241, None, Some(parent)).await;
    let worker = life.f.members[1].endpoint();
    let owner = life.f.members[0].endpoint();
    let thread = life.thread().await;
    let generation = rtk_types::Generation(1);
    let start = async |request, text, lease| {
        let input = life
            .about(
                0,
                request,
                text,
                Some(BurnTrigger::OnOperationalClose),
                None,
            )
            .await;
        until(async || worker.body(input).await.is_ok()).await;
        let claim = worker
            .claim_for(space, thread, request, generation, lease)
            .await
            .unwrap();
        life.accepted(1, claim).await;
        input
    };
    let first = start(lapsed, "lapsed input", DurationMs::from_secs(1)).await;
    let second = start(running, "running input", DurationMs::from_mins(5)).await;
    // The first claim was sequenced before the wait began.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let cancel = owner
        .safety_control(
            space,
            rtk_delivery::SafetyCommand::Cancel {
                request: parent,
                cleanup: vec![],
                reason: "stop both".into(),
            },
        )
        .await
        .unwrap();
    life.accepted(0, cancel).await;
    assert!(worker.body(second).await.is_ok());
    assert!(life.host(second).await.is_some());
    let Some(rtk_delivery::SafetyView::Cancellation(done)) =
        worker.cancellation(space, lapsed).await.unwrap()
    else {
        panic!("missing cancellation")
    };
    assert_eq!(done.state(), rtk_delivery::CancellationState::CleanedUp);
    assert_eq!(
        worker
            .request_snapshot(space, lapsed)
            .await
            .unwrap()
            .unwrap()
            .state,
        rtk_delivery::RequestState::OperationallyClosed
    );
    until(async || life.host(first).await.is_none()).await;
    life.gone(1, first).await;
    let release = worker
        .release_claim(space, thread, running, generation)
        .await
        .unwrap();
    life.accepted(1, release).await;
    until(async || life.host(second).await.is_none()).await;
    life.gone(1, second).await;
    life.close().await;
}

/// §14.4. Retrying the parent's cancellation can supply the first
/// sequenced evidence that a child's executor no longer holds a lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeated_parent_cancellation_rechecks_outstanding_child_leases() {
    use rtk_delivery::{CancellationState, SafetyCommand, SafetyView};
    let life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    let space = life.space();
    let parent = life.ask(242, None).await;
    let child = life.ask_under(243, None, Some(parent)).await;
    let input = life
        .about(
            0,
            child,
            "still working",
            Some(BurnTrigger::OnOperationalClose),
            None,
        )
        .await;
    let worker = life.f.members[1].endpoint();
    let owner = life.f.members[0].endpoint();
    until(async || worker.body(input).await.is_ok()).await;
    let claim = worker
        .claim_for(
            space,
            life.thread().await,
            child,
            rtk_types::Generation(1),
            DurationMs::from_secs(8),
        )
        .await
        .unwrap();
    life.accepted(1, claim).await;
    let cancel = async |reason: &str| {
        let id = owner
            .safety_control(
                space,
                SafetyCommand::Cancel {
                    request: parent,
                    cleanup: vec![],
                    reason: reason.into(),
                },
            )
            .await
            .unwrap();
        life.accepted(0, id).await;
    };
    cancel("stop").await;
    assert!(worker.body(input).await.is_ok());
    assert!(life.host(input).await.is_some());
    tokio::time::sleep(std::time::Duration::from_secs(8)).await;
    assert!(worker.body(input).await.is_ok());
    cancel("lease expired").await;
    until(async || life.host(input).await.is_none()).await;
    life.gone(1, input).await;
    for member in [owner, worker] {
        assert_eq!(
            member
                .request_snapshot(space, child)
                .await
                .unwrap()
                .unwrap()
                .state,
            rtk_delivery::RequestState::OperationallyClosed
        );
        let Some(SafetyView::Cancellation(done)) = member.cancellation(space, child).await.unwrap()
        else {
            panic!("missing cancellation")
        };
        assert_eq!(done.state(), CancellationState::CleanedUp);
    }
    life.close().await;
}

/// §6.5, §8.4. The reader lost the appointment body, but receives both
/// the authority's dispute and its resolution as ordinary messages.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_erased_appointment_still_protects_disputed_evidence() {
    let mut life = Life::new().await;
    life.envelope(DurationMs::ZERO, None).await;
    life.admit_newcomer().await;
    let space = life.space();
    let request = life.ask(244, None).await;
    let evidence = life
        .about(
            0,
            request,
            "protected",
            Some(BurnTrigger::OnDisputeClose),
            None,
        )
        .await;
    drop(life.api.remove(2));
    drop(life.f.members.remove(2));
    let owner = life.f.members[0].endpoint();
    let party = life.f.members[1].endpoint();
    // The broker refuses an explicit burn of an authority control. Only
    // the appointment inherits this default and expires with the answer.
    life.envelope(DurationMs::ZERO, Some(BurnTrigger::OnOperationalClose))
        .await;
    let id = owner
        .coordinate(
            space,
            rtk_delivery::CoordinationCommand::AcceptanceAuthority {
                request,
                authority: life.f.members[1].principal(),
            },
        )
        .await
        .unwrap();
    let appointment = life.accepted(0, id).await;
    life.envelope(DurationMs::ZERO, None).await;
    life.answer(request, b"done").await;
    until(async || life.host(appointment).await.is_none()).await;
    let id = party
        .dispute_request(space, request, "check".into(), false)
        .await
        .unwrap();
    let dispute = life.accepted(1, id).await;
    let runtime = support::open_runtime(life.f.dirs[2].path()).await;
    support::connect(&runtime, &life.f.address).await;
    let reader = runtime.endpoint();
    until(async || reader.space_info(space).await.unwrap().cursor >= dispute.seq).await;
    assert!(reader.body(appointment).await.is_err());
    assert!(reader.body(evidence).await.is_ok());
    let id = party
        .dispute_request(space, request, "checked".into(), true)
        .await
        .unwrap();
    let resolution = life.accepted(1, id).await;
    until(async || reader.space_info(space).await.unwrap().cursor >= resolution.seq).await;
    assert!(
        reader.body(resolution).await.is_ok(),
        "a proven resolution must be readable"
    );
    assert_eq!(
        reader
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap()
            .state,
        rtk_delivery::RequestState::DisputeClosed
    );
    until(async || {
        !reader
            .message_tombstones(evidence)
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    drop(runtime);
    life.close().await;
}

/// §19. The local API must be able to return the sequencer's refusal intact,
/// including when a read would consume a shared view.
#[test]
fn a_closed_space_is_reported_without_losing_the_reason() {
    use rtk_api::OperationId::*;
    for operation in [
        Burn,
        MessageRead,
        MessageModerate,
        QuorumArrange,
        RequestForceClose,
        Floor,
        LinkCreate,
        Paste,
        WebhookRegister,
        BridgeAttach,
        NotifyAdd,
    ] {
        let answer =
            rtkd_core::api::reported(operation, Outcome::BrokerRecordRegressed, None, None)
                .unwrap();
        assert_eq!(answer["reply"]["outcome"], "broker-record-regressed");
    }
}
