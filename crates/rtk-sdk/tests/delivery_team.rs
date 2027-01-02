//! Multi-principal lifecycle authority and automatic delivery recovery (PRD §4.6, §6.5–§6.6, §10.1, §14.3–§14.4).
mod common;
#[path = "common/retry.rs"]
mod retry;

use common::{Member, Pki, SqliteBroker, WAIT, eventually, introduce, join};
use rtk_delivery::{
    AcceptanceEvidence, BudgetCommand as Budget, BudgetId, BudgetMode,
    CoordinationCommand as Coordinate, CredentialControl, RequestState, SafetyCommand,
};
use rtk_proto::{Audience, PrincipalKind, ResultStatus};
use rtk_sdk::{BrokerClient, EffectRunner, RequestSpec, SpaceKind};
use rtk_types::{
    DurationMs, Generation, HasOutcome, Outcome, PrincipalId, RequestId, Seq, SpaceId, WakeLevel,
};
use std::sync::Arc;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retention_floor_still_allows_work_to_be_claimed() {
    let team = Team::new(9180).await;
    let floor = DurationMs::from_secs(60);
    let space = team
        .alice
        .endpoint
        .create_named_space(
            team.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
            rtk_sdk::space_management::CreationOptions {
                name: "Retained work".into(),
                policy: None,
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                default_burn: None,
                retention: Some(rtk_types::RetentionClass::new(floor, None).unwrap()),
                group: Default::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
        )
        .await
        .unwrap();
    join(&team.pki, &team.alice, &team.a, &team.bob, space).await;
    common::confirm_growth(&team.alice, space).await;
    let (seq, request) = ask(
        &team.pki,
        space,
        &team.alice,
        &team.alice,
        &team.a,
        team.bob.principal,
    )
    .await;
    through(&team.bob, space, seq).await;
    let worker = &team.bob.endpoint;
    assert_eq!(
        worker.managed_policy(space).await.unwrap().retention_floor,
        floor
    );
    assert!(
        worker
            .request_snapshot(space, request)
            .await
            .unwrap()
            .is_some()
    );
    EffectRunner::new(worker.clone())
        .claim(&team.b, space, request, Generation(1))
        .await
        .expect("a worker can claim without asking for early erasure");
    let thread = worker.space_info(space).await.unwrap().main_thread;
    let report = worker
        .progress_for_request(space, request, "working".into())
        .await
        .unwrap();
    team.b.wait_accepted(report, WAIT).await.unwrap();
    let partial = || {
        let mut explicit = rtk_sdk::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Progress(rtk_proto::ProgressPayload {
                request,
                note: "explicit".into(),
            }),
        );
        explicit.request = Some(rtk_sdk::RequestHeader {
            request_id: request,
            parent: None,
            op_class: rtk_types::OpClass::Inform,
            effect_class: None,
            capability: None,
            effect_key: None,
        });
        explicit
    };
    let plain = worker.send(partial()).await.unwrap();
    team.b.wait_accepted(plain, WAIT).await.unwrap();
    // Explicitly requesting the same early erasure must still fail.
    let mut explicit = partial();
    explicit.state_change = Some((rtk_proto::StateChange::Renew, Generation(1)));
    explicit.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::OnOperationalClose]),
        hide_until_floor: false,
    });
    assert_eq!(
        worker.send(explicit).await.unwrap_err().outcome(),
        Outcome::BurnConflictsRetentionFloor
    );

    let release = worker
        .release_claim(space, thread, request, Generation(1))
        .await
        .unwrap();
    through(
        &team.alice,
        space,
        team.b.wait_accepted(release, WAIT).await.unwrap(),
    )
    .await;
    let state = team
        .alice
        .endpoint
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap();
    assert!(state.claim.is_none());
    assert_eq!(state.last_generation, Generation(1));
    let log = team.broker.log(space).await;
    let reports: Vec<_> = log
        .iter()
        .map(|item| &item.header.statement)
        .filter(|header| header.kind == rtk_types::Kind::Progress)
        .collect();
    assert_eq!(reports.len(), 4);
    assert_eq!(reports[2].claimed_state_change, None);
    assert_eq!(reports[2].claim_generation, Generation(1));
    for header in reports {
        assert_eq!(header.retention_class.floor(), floor);
        assert_eq!(header.retention_class.ceiling(), None);
        assert_eq!(header.burn_class, rtk_proto::HeaderBurnClass::default());
    }

    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn progress_respects_an_allowlist_without_operational_close() {
    use rtk_sdk::space_management::{PolicyChange, RetentionOptions, TriggerKind};
    let team = Team::new(9185).await;
    let owner = &team.alice.endpoint;
    let base = owner.managed_policy(team.space).await.unwrap().generation;
    let default = rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AfterDuration {
            after: DurationMs::from_hours(1),
        }]),
        hide_until_floor: false,
    };
    let (id, _) = owner
        .change_space_policy(
            team.space,
            base,
            PolicyChange {
                retention_options: Some(RetentionOptions {
                    allowed_triggers: [TriggerKind::AfterDuration].into(),
                    compact_tombstones: false,
                    force_mls_update: true,
                    reporting: false,
                }),
                default_burn: Some(default.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let request = team.submit().await;
    EffectRunner::new(team.bob.endpoint.clone())
        .claim(&team.b, team.space, request, Generation(1))
        .await
        .unwrap();
    let log = team.broker.log(team.space).await;
    let claim = log
        .iter()
        .find(|item| item.header.statement.kind == rtk_types::Kind::Progress)
        .unwrap();
    assert_eq!(claim.header.statement.burn_class, default);
    team.close().await;
}

struct Team {
    pki: Pki,
    clock: rtk_env::ManualClock,
    broker: SqliteBroker,
    alice: Member,
    bob: Member,
    carol: Member,
    a: BrokerClient,
    b: BrokerClient,
    c: BrokerClient,
    space: SpaceId,
}
impl Team {
    async fn new(seed: u64) -> Self {
        let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
        let pki = Pki::new(Arc::new(clock.clone()));
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
        let carol = Member::enroll(&pki, seed + 2, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        introduce(&alice, &carol).await;
        introduce(&bob, &carol).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
        for client in [&a, &b, &c] {
            client.connected(WAIT).await.unwrap();
        }
        let space = alice
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                SpaceKind::Group,
            )
            .await
            .unwrap();
        join(&pki, &alice, &a, &bob, space).await;
        join(&pki, &alice, &a, &carol, space).await;
        let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().epoch == epoch
        })
        .await;
        let changes = bob.endpoint.membership_changes(space).await.unwrap();
        if let Some(proposal) = changes.proposal {
            let key = rtk_crypto::KeyStore::signing_key(&*bob.keystore, rtk_sdk::DEVICE_KEY)
                .unwrap()
                .unwrap();
            let confirmation = rtk_proto::Signed::sign(
                rtk_proto::CeremonyConfirmation {
                    proposal: proposal.id,
                    class: rtk_proto::CeremonyClass::DestinationGrowth,
                    decision: rtk_proto::CeremonyDecision::Confirm,
                    rendered: rtk_proto::rendered_digest(&proposal, &changes.rendered).unwrap(),
                    channel: rtk_proto::CeremonyChannel::SeparateDevice,
                    device: bob.device,
                    confirmed_at: bob.endpoint.now(),
                },
                &key,
            )
            .unwrap();
            bob.endpoint
                .acknowledge_membership(space, Some(confirmation))
                .await
                .unwrap();
        }

        let id = alice
            .endpoint
            .publish_authority(
                space,
                carol.principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(
                        ["read", "send", "claim", "wake:normal"]
                            .into_iter()
                            .map(|r| rtk_policy::Right::new(r).unwrap())
                            .collect(),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let seq = a.wait_accepted(id, WAIT).await.unwrap();
        through(&bob, space, seq).await;
        through(&carol, space, seq).await;
        Self {
            pki,
            clock,
            broker,
            alice,
            bob,
            carol,
            a,
            b,
            c,
            space,
        }
    }
    async fn through(&self, seq: Seq) {
        for member in [&self.alice, &self.bob, &self.carol] {
            through(member, self.space, seq).await;
        }
    }
    async fn submit(&self) -> RequestId {
        self.submit_as(&self.alice, &self.a).await
    }
    async fn submit_as(&self, author: &Member, client: &BrokerClient) -> RequestId {
        let (seq, request) = ask(
            &self.pki,
            self.space,
            &self.alice,
            author,
            client,
            self.bob.principal,
        )
        .await;
        self.through(seq).await;
        request
    }
    async fn coordinate_as(&self, actor: &Member, client: &BrokerClient, command: Coordinate) {
        let id = actor
            .endpoint
            .coordinate(self.space, command)
            .await
            .unwrap();
        self.through(client.wait_accepted(id, WAIT).await.unwrap())
            .await;
    }
    async fn complete(&self, request: RequestId) {
        let before = self.alice.endpoint.space_info(self.space).await.unwrap();
        EffectRunner::new(self.bob.endpoint.clone())
            .claim(&self.b, self.space, request, Generation(1))
            .await
            .unwrap();
        let thread = self
            .bob
            .endpoint
            .space_info(self.space)
            .await
            .unwrap()
            .main_thread;
        let id = self
            .bob
            .endpoint
            .send_result(
                self.space,
                thread,
                request,
                ResultStatus::Completed,
                Vec::new(),
            )
            .await
            .unwrap();
        self.through(self.b.wait_accepted(id, WAIT).await.unwrap())
            .await;
        for member in [&self.alice, &self.bob, &self.carol] {
            past(member, self.space, before.epoch).await;
        }
    }
    async fn sequence_forged_control(self, name: &str, body: Vec<u8>) -> Self {
        self.sequence_refused_control(name, body, Outcome::PolicyDenied)
            .await
    }
    async fn sequence_refused_control(
        mut self,
        name: &str,
        body: Vec<u8>,
        expected: Outcome,
    ) -> Self {
        // Queue a generic sealed control, bypassing the lifecycle/safety/workflow API preview,
        // then submit its immutable bytes through a raw authenticated broker session.
        self.c.close().await;
        let thread = self
            .carol
            .endpoint
            .space_info(self.space)
            .await
            .unwrap()
            .main_thread;
        let id = self
            .carol
            .endpoint
            .send(rtk_sdk::Compose::new(
                self.space,
                thread,
                rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                    name: name.into(),
                    body,
                }),
            ))
            .await
            .unwrap();
        let (_, send) = self
            .carol
            .endpoint
            .outbox_batch(64)
            .await
            .unwrap()
            .into_iter()
            .find(|(outbox, _)| *outbox == id)
            .unwrap();
        let accepted: rtk_proto::SendAccepted = self
            .broker
            .sequence_raw(self.carol.device, send.clone())
            .await
            .open()
            .unwrap();
        let message = accepted.annotation.statement.message_ref();
        self.carol
            .endpoint
            .process_delivery(rtk_proto::Deliver {
                annotation: accepted.annotation,
                header: send.header,
                mls: send.mls,
            })
            .await
            .unwrap();
        self.c = BrokerClient::start(self.carol.endpoint.clone(), self.broker.connector());
        self.c.connected(WAIT).await.unwrap();
        self.through(message.seq).await;
        // Check both foreign receivers, plus the sender receiving its own sequenced control.
        for member in [&self.alice, &self.bob] {
            let history = member.endpoint.history(self.space).await.unwrap();
            assert_eq!(
                history
                    .iter()
                    .find(|row| row.message == message)
                    .unwrap()
                    .status,
                rtk_sdk::HistoryStatus::Denied(expected.clone())
            );
        }
        assert_eq!(
            self.carol.endpoint.outbox_status(id).await.unwrap(),
            rtk_sdk::OutboxStatus::Failed(expected)
        );
        self
    }
    async fn main_thread(&self) -> rtk_types::ThreadId {
        let info = self.alice.endpoint.space_info(self.space).await.unwrap();
        info.main_thread
    }
    async fn close(self) {
        self.a.close().await;
        self.b.close().await;
        self.c.close().await;
    }
}
/// `author` asks for something in `space` under a capability `issuer` grants.
async fn ask(
    pki: &Pki,
    space: SpaceId,
    issuer: &Member,
    author: &Member,
    client: &BrokerClient,
    wakes: PrincipalId,
) -> (Seq, RequestId) {
    let info = author.endpoint.space_info(space).await.unwrap();
    let capability = issuer
        .endpoint
        .grant_capability(
            space,
            author.endpoint.device_key(),
            [rtk_policy::Right::new("send").unwrap()].into(),
            DurationMs::from_hours(2),
        )
        .await
        .unwrap();
    let (outbox, request) = author
        .endpoint
        .request(RequestSpec {
            space,
            thread: info.main_thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_hours(2)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: [wakes].into_iter().collect(),
        })
        .await
        .unwrap();
    (client.wait_accepted(outbox, WAIT).await.unwrap(), request)
}

async fn through(member: &Member, space: SpaceId, seq: Seq) {
    eventually(&member.endpoint, || async {
        member.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
}

/// A result burns the claim before it, and the device that claimed then ends `epoch` in a commit of
/// its own (§8.1). What is sealed before that commit arrives is refused, and is tried again only
/// after a while, which never passes on a clock that stands still.
async fn past(member: &Member, space: SpaceId, epoch: u64) {
    eventually(&member.endpoint, || async {
        member.endpoint.space_info(space).await.unwrap().epoch > epoch
    })
    .await;
}

/// Let `clock` run on while `wait` does. A send is refused once in a while, for one because another
/// member's commit came first. Its sender tries again after a time by its own clock, and that never
/// passes on one that stands still.
async fn running<T>(clock: &rtk_env::ManualClock, wait: impl Future<Output = T>) -> T {
    const STEP: u64 = 20;
    tokio::pin!(wait);
    loop {
        tokio::select! {
            done = &mut wait => return done,
            () = tokio::time::sleep(std::time::Duration::from_millis(STEP)) => {
                clock.advance(DurationMs::from_millis(STEP));
            }
        }
    }
}

#[derive(Clone, Copy)]
enum DeliveryWriteFailure {
    Cancellation,
    Constraints,
    Coordination,
    Lifecycle,
    Interrupt,
}

/// PRD §6.4/§10.1: a failed local write leaves a sequenced item pending, with no denial.
async fn delivery_write_failure(case: DeliveryWriteFailure) {
    let team = Team::new(7900 + case as u64 * 10).await;
    let request = team.submit().await;
    let thread = team
        .alice
        .endpoint
        .space_info(team.space)
        .await
        .unwrap()
        .main_thread;
    if matches!(case, DeliveryWriteFailure::Lifecycle) {
        EffectRunner::new(team.bob.endpoint.clone())
            .claim(&team.b, team.space, request, Generation(1))
            .await
            .unwrap();
        let result = team
            .bob
            .endpoint
            .send_result(
                team.space,
                thread,
                request,
                ResultStatus::Completed,
                Vec::new(),
            )
            .await
            .unwrap();
        team.through(team.b.wait_accepted(result, WAIT).await.unwrap())
            .await;
    }
    if matches!(case, DeliveryWriteFailure::Interrupt) {
        let mut rights = team
            .alice
            .endpoint
            .authority_view(team.space, team.alice.principal)
            .await
            .unwrap()
            .rights;
        rights.insert(rtk_policy::Right::new("interrupt").unwrap());
        let update = team
            .alice
            .endpoint
            .publish_authority(
                team.space,
                team.alice.principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(rights),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        team.through(team.a.wait_accepted(update, WAIT).await.unwrap())
            .await;
    }
    team.b.close().await;
    let workflow = RequestId::from_bytes([79; 16]);
    let (outbox, kind) = match case {
        DeliveryWriteFailure::Cancellation => (
            team.alice
                .endpoint
                .safety_control(
                    team.space,
                    SafetyCommand::Cancel {
                        request,
                        cleanup: Vec::new(),
                        reason: "stop this request".into(),
                    },
                )
                .await
                .unwrap(),
            "cancellation-request",
        ),
        DeliveryWriteFailure::Constraints => (
            team.alice
                .endpoint
                .add_request_constraints(
                    team.space,
                    request,
                    [rtk_policy::Constraint::NoExternalEffects].into(),
                )
                .await
                .unwrap(),
            "request-constraints",
        ),
        DeliveryWriteFailure::Coordination => (
            team.alice
                .endpoint
                .coordinate(
                    team.space,
                    Coordinate::CreateWorkflow {
                        workflow,
                        steps: vec![rtk_delivery::WorkflowStep {
                            request,
                            effect_class: rtk_types::EffectClass::E1,
                            compensation: None,
                            dependencies: Default::default(),
                        }],
                    },
                )
                .await
                .unwrap(),
            "coordination-workflow",
        ),
        DeliveryWriteFailure::Lifecycle => (
            team.alice
                .endpoint
                .accept_request(
                    team.space,
                    request,
                    vec![AcceptanceEvidence::ArtifactHash([79; 32])],
                )
                .await
                .unwrap(),
            "request-lifecycle",
        ),
        DeliveryWriteFailure::Interrupt => {
            let mut compose = rtk_sdk::Compose::new(
                team.space,
                thread,
                rtk_proto::Payload::Interrupt(rtk_proto::InterruptPayload {
                    request: Some(request),
                    reason: "yield before the next tool".into(),
                    deadline: team.pki.now().saturating_add(DurationMs::from_secs(30)),
                }),
            );
            // Bob records Carol's reporting slot on delivery. His own safe-point
            // request starts only when he actually takes the granted interrupt.
            team.bob.endpoint.set_wake_ceiling(WakeLevel::Interrupt);
            compose.wake_targets = [team.bob.principal, team.carol.principal].into();
            compose.audience = Audience::Principals(compose.wake_targets.clone());
            compose.wake = WakeLevel::Interrupt;
            (
                team.alice.endpoint.send(compose).await.unwrap(),
                "cooperative-interrupt",
            )
        }
    };
    let sequence = team.a.wait_accepted(outbox, WAIT).await.unwrap();
    let cursor = team
        .bob
        .endpoint
        .space_info(team.space)
        .await
        .unwrap()
        .cursor;
    let deliveries = team.broker.log(team.space).await;
    for delivery in deliveries.iter().filter(|delivery| {
        delivery.annotation.statement.seq > cursor && delivery.annotation.statement.seq < sequence
    }) {
        team.bob
            .endpoint
            .process_delivery(delivery.clone())
            .await
            .unwrap();
    }
    let delivery = deliveries
        .into_iter()
        .find(|delivery| delivery.annotation.statement.seq == sequence)
        .unwrap();
    let reference = delivery.annotation.statement.message_ref();
    let cursor = team
        .bob
        .endpoint
        .space_info(team.space)
        .await
        .unwrap()
        .cursor;
    assert_eq!(cursor.0 + 1, sequence.0);
    let database = rusqlite::Connection::open(&team.bob.db).unwrap();
    database
        .execute_batch(&format!(
            "CREATE TRIGGER fail_delivery_write BEFORE INSERT ON sdk_records
             WHEN NEW.kind='{kind}'
             BEGIN SELECT RAISE(ABORT, 'injected delivery write failure'); END;"
        ))
        .unwrap();
    assert!(matches!(
        team.bob
            .endpoint
            .process_delivery(delivery.clone())
            .await
            .unwrap_err(),
        rtk_sdk::SdkError::Store(_)
    ));
    assert_eq!(
        team.bob
            .endpoint
            .space_info(team.space)
            .await
            .unwrap()
            .cursor,
        cursor
    );
    assert!(
        team.bob
            .endpoint
            .history_entry(reference)
            .await
            .unwrap()
            .is_none()
    );
    database
        .execute_batch("DROP TRIGGER fail_delivery_write")
        .unwrap();
    let reports = team.bob.endpoint.process_delivery(delivery).await.unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].denial.is_none());
    // Observe the original report before storage sorts equal timestamps by kind.
    assert_eq!(
        reports[0]
            .receipts
            .iter()
            .map(|r| r.statement.kind())
            .collect::<Vec<_>>(),
        [
            rtk_proto::ReceiptKind::DeliveredToEndpoint,
            rtk_proto::ReceiptKind::Validated
        ]
    );
    assert_eq!(
        team.bob
            .endpoint
            .space_info(team.space)
            .await
            .unwrap()
            .cursor,
        sequence
    );
    match case {
        DeliveryWriteFailure::Cancellation => {
            let Some(rtk_delivery::SafetyView::Cancellation(cancel)) = team
                .bob
                .endpoint
                .cancellation(team.space, request)
                .await
                .unwrap()
            else {
                panic!("the retried cancellation must be recorded");
            };
            assert_eq!(cancel.state(), rtk_delivery::CancellationState::CleanedUp);
        }
        DeliveryWriteFailure::Constraints => assert!(
            team.bob
                .endpoint
                .inherited_constraints(team.space, request)
                .await
                .unwrap()
                .as_set()
                .contains(&rtk_policy::Constraint::NoExternalEffects)
        ),
        DeliveryWriteFailure::Coordination => {
            let rtk_delivery::CoordinationView::Workflow(graph) = team
                .bob
                .endpoint
                .coordination(team.space, workflow)
                .await
                .unwrap()
            else {
                panic!("the retried workflow must be recorded");
            };
            assert_eq!(
                graph.state(request),
                Some(rtk_delivery::WorkflowStepState::Pending)
            );
        }
        DeliveryWriteFailure::Lifecycle => assert_eq!(
            team.bob
                .endpoint
                .request_snapshot(team.space, request)
                .await
                .unwrap()
                .unwrap()
                .state,
            RequestState::Accepted
        ),
        DeliveryWriteFailure::Interrupt => {
            assert_eq!(
                team.bob.endpoint.dispatch(reference).await.unwrap().level,
                WakeLevel::Interrupt
            );
            let rtk_delivery::SafetyView::Interrupt(interrupt) = team
                .bob
                .endpoint
                .cooperative_interrupt(reference)
                .await
                .unwrap()
            else {
                panic!("the retried interrupt must be recorded");
            };
            assert_eq!(interrupt.state(), rtk_delivery::InterruptState::Notified);
        }
    }
    team.a.close().await;
    team.c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancellation_write_failure_preserves_the_delivery_for_retry() {
    delivery_write_failure(DeliveryWriteFailure::Cancellation).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_constraint_write_failure_preserves_the_delivery_for_retry() {
    delivery_write_failure(DeliveryWriteFailure::Constraints).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_coordination_write_failure_preserves_the_delivery_for_retry() {
    delivery_write_failure(DeliveryWriteFailure::Coordination).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lifecycle_write_failure_preserves_the_delivery_for_retry() {
    delivery_write_failure(DeliveryWriteFailure::Lifecycle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interrupt_write_failure_preserves_the_delivery_for_retry() {
    delivery_write_failure(DeliveryWriteFailure::Interrupt).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unread_acceptance_is_recovered_from_a_member() {
    let mut team = Team::new(7925).await;
    let request = team.submit().await;
    team.complete(request).await;
    team.c.close().await;
    let evidence = vec![AcceptanceEvidence::ArtifactHash([17; 32])];
    let id = team
        .alice
        .endpoint
        .accept_request(team.space, request, evidence.clone())
        .await
        .unwrap();
    let seq = team.a.wait_accepted(id, WAIT).await.unwrap();
    let carol = &team.carol.endpoint;
    let cursor = carol.space_info(team.space).await.unwrap().cursor;
    for mut item in team.broker.log(team.space).await {
        if item.annotation.statement.seq > cursor {
            if item.annotation.statement.seq == seq {
                item.mls.clear();
            }
            carol.process_delivery(item).await.unwrap();
        }
    }
    assert!(
        carol
            .acceptance_evidence(team.space, request)
            .await
            .unwrap()
            .is_none()
    );
    team.c = BrokerClient::start(carol.clone(), team.broker.connector());
    team.c.connected(WAIT).await.unwrap();
    carol.request_state_confirmations().await.unwrap();
    eventually(carol, || async {
        carol
            .acceptance_evidence(team.space, request)
            .await
            .unwrap()
            .is_some_and(|proof| proof.statement.statement.evidence == evidence)
    })
    .await;
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_controls_share_evidence_and_dispute_state() {
    let team = Team::new(7920).await;
    for control in 0..3 {
        let request = team.submit().await;
        team.complete(request).await;
        team.coordinate_as(
            &team.alice,
            &team.a,
            Coordinate::AcceptanceAuthority {
                request,
                authority: team.bob.principal,
            },
        )
        .await;
        let evidence = vec![AcceptanceEvidence::ArtifactHash([92; 32])];
        let id = match control {
            0 => team
                .bob
                .endpoint
                .accept_request(team.space, request, evidence.clone())
                .await
                .unwrap(),
            1 => team
                .bob
                .endpoint
                .accept_result(team.space, request, evidence.clone())
                .await
                .unwrap(),
            _ => {
                let key =
                    rtk_crypto::KeyStore::signing_key(&*team.bob.keystore, rtk_sdk::DEVICE_KEY)
                        .unwrap()
                        .unwrap();
                let signed = rtk_proto::Signed::sign(
                    rtk_delivery::AcceptanceStatement {
                        request,
                        generation: Generation(1),
                        authority: team.bob.principal,
                        evidence: evidence.clone(),
                        at: team.pki.now().saturating_add(DurationMs::from_millis(500)),
                    },
                    &key,
                )
                .unwrap();
                let thread = team
                    .bob
                    .endpoint
                    .space_info(team.space)
                    .await
                    .unwrap()
                    .main_thread;
                team.bob
                    .endpoint
                    .send(rtk_sdk::Compose::new(
                        team.space,
                        thread,
                        rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                            name: "rtk-sdk.acceptance".into(),
                            body: rtk_codec::to_vec(&signed).unwrap(),
                        }),
                    ))
                    .await
                    .unwrap()
            }
        };
        team.through(team.b.wait_accepted(id, WAIT).await.unwrap())
            .await;
        for member in [&team.alice, &team.bob, &team.carol] {
            let snapshot = member
                .endpoint
                .request_snapshot(team.space, request)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                (snapshot.state, snapshot.accepted),
                (RequestState::Accepted, true)
            );
            let retained = member
                .endpoint
                .acceptance_evidence(team.space, request)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(retained.statement.statement.evidence, evidence);
            assert!(!retained.dispute_closed);
        }
        for resolve in [false, true] {
            let id = team
                .alice
                .endpoint
                .dispute_request(
                    team.space,
                    request,
                    "review retained evidence".into(),
                    resolve,
                )
                .await
                .unwrap();
            team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
                .await;
            for member in [&team.alice, &team.bob, &team.carol] {
                let retained = member
                    .endpoint
                    .acceptance_evidence(team.space, request)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    retained.dispute_closed, resolve,
                    "evidence follows the sequenced dispute state"
                );
            }
        }
    }
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn burned_locator_keeps_the_signed_acceptance_and_attests_the_loss() {
    let team = Team::new(7956).await;
    let request = team.submit().await;
    team.complete(request).await;
    let alice = &team.alice.endpoint;
    let id = alice
        .send_text(team.space, team.main_thread().await, "test report".into())
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let source = alice.sent_ref(id).await.unwrap();
    let locator = alice
        .create_locator_artifact(rtk_proto::LocatorTarget {
            kind: rtk_proto::LocatorKind::Message,
            space: team.space,
            seq: source.seq,
            header_digest: source.header_digest,
        })
        .await
        .unwrap();
    let id = alice
        .accept_result(
            team.space,
            request,
            vec![AcceptanceEvidence::Locator(locator)],
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let before = alice
        .acceptance_evidence(team.space, request)
        .await
        .unwrap()
        .unwrap();
    assert!(before.evidence[0].available);
    assert!(before.evidence[0].attestation.is_none());
    alice.burn_local(source).await.unwrap();
    let after = alice
        .acceptance_evidence(team.space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(before.statement.statement, after.statement.statement);
    assert!(!after.evidence[0].available);
    assert!(
        after.evidence[0]
            .attestation
            .as_deref()
            .unwrap()
            .contains("content no longer available")
    );
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_end_attests_loss_without_revoking_acceptance() {
    let team = Team::new(7961).await;
    let alice = &team.alice.endpoint;
    for relative in [false, true] {
        let request = team.submit().await;
        team.complete(request).await;
        let mut compose = rtk_sdk::Compose::new(
            team.space,
            team.main_thread().await,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: "retained citation".into(),
                supersedes: None,
            }),
        );
        let file = alice
            .prepare_attachment(
                team.space,
                std::io::Cursor::new(b"proof".to_vec()),
                "proof".into(),
                "text/plain".into(),
                5,
                &team.a,
            )
            .await
            .unwrap();
        let life = DurationMs::from_secs(8);
        compose.attachments.push(if relative {
            file.expire_after(life).unwrap()
        } else {
            file.expire_at(team.pki.now().saturating_add(life)).unwrap()
        });
        let id = alice.send(compose).await.unwrap();
        team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
            .await;
        let source = alice.sent_ref(id).await.unwrap();
        team.clock.advance(DurationMs::from_secs(4));
        let id = alice
            .accept_result(
                team.space,
                request,
                vec![AcceptanceEvidence::Message(source)],
            )
            .await
            .unwrap();
        team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
            .await;
        let before = alice
            .acceptance_evidence(team.space, request)
            .await
            .unwrap()
            .unwrap();
        assert!(before.evidence[0].available);
        team.clock.advance(DurationMs::from_secs(4));
        let after = alice
            .acceptance_evidence(team.space, request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(before.statement, after.statement);
        assert!(!after.evidence[0].available);
        assert!(
            after.evidence[0]
                .attestation
                .as_ref()
                .unwrap()
                .contains("content no longer available")
        );
        assert!(alice.body(source).await.unwrap().attachments[0].erased);
    }
    team.close().await;
}

async fn completed_with_contract(seed: u64) -> (Team, RequestId) {
    let team = Team::new(seed).await;
    let thread = team
        .alice
        .endpoint
        .space_info(team.space)
        .await
        .unwrap()
        .main_thread;
    let capability = team
        .alice
        .endpoint
        .grant_capability(
            team.space,
            team.alice.endpoint.device_key(),
            [rtk_policy::Right::new("send").unwrap()].into(),
            DurationMs::from_hours(2),
        )
        .await
        .unwrap();
    let (id, request) = team
        .alice
        .endpoint
        .request_with_contract_idempotent(
            RequestSpec {
                space: team.space,
                thread,
                op: "send".into(),
                args: Vec::new(),
                capability,
                deadline: team.pki.now().saturating_add(DurationMs::from_hours(2)),
                parent: None,
                audience: Audience::ThreadSubscribers,
                wake: WakeLevel::None,
                wake_targets: Default::default(),
            },
            None,
            RequestId::from_bytes([93; 16]),
            [93; 32],
            true,
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    team.complete(request).await;
    (team, request)
}

#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_acceptance_still_counts_at_its_sender() {
    let (mut team, request) = completed_with_contract(7934).await;
    let space = team.space;
    let alice = &team.alice.endpoint;
    let mut evidence = rtk_sdk::Compose::new(
        space,
        team.main_thread().await,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "available for exactly one dispute window".into(),
            supersedes: None,
        }),
    );
    evidence.retention =
        rtk_types::RetentionClass::new(DurationMs::ZERO, Some(rtk_types::defaults::DISPUTE_WINDOW));
    let id = alice.send(evidence).await.unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let citation = AcceptanceEvidence::Message(alice.sent_ref(id).await.unwrap());
    team.a.close().await;
    let id = alice
        .accept_request(space, request, vec![citation])
        .await
        .unwrap();
    // Legal at composition, too short at sequencing.
    team.clock.advance(DurationMs::from_secs(1));
    team.a = BrokerClient::start(alice.clone(), team.broker.connector());
    team.a.connected(WAIT).await.unwrap();
    let refused = team.a.wait_accepted(id, WAIT).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::BurnConflictsAcceptanceContract);
    let at = alice.space_info(space).await.unwrap().cursor;
    team.through(at).await;
    let expected = team.bob.endpoint.false_anchor(space).await.unwrap();
    for member in [&team.alice, &team.bob, &team.carol] {
        assert!(
            member
                .endpoint
                .acceptance_evidence(space, request)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(member.endpoint.false_anchor(space).await.unwrap(), expected);
    }
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_acceptance_controls_enforce_the_reproducible_evidence_contract() {
    let (mut team, request) = completed_with_contract(7930).await;
    let thread = team.main_thread().await;
    let mut short = rtk_sdk::Compose::new(
        team.space,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "expires before dispute close".into(),
            supersedes: None,
        }),
    );
    short.attachments.push(
        team.alice
            .endpoint
            .prepare_attachment(
                team.space,
                std::io::Cursor::new(b"evidence".to_vec()),
                "item".into(),
                "text/plain".into(),
                100,
                &team.a,
            )
            .await
            .unwrap()
            .expire_after(DurationMs::from_hours(1))
            .unwrap(),
    );
    let id = team.alice.endpoint.send(short).await.unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let evidence = vec![AcceptanceEvidence::Message(
        team.alice.endpoint.sent_ref(id).await.unwrap(),
    )];
    for result_api in [false, true] {
        let refused = if result_api {
            team.alice
                .endpoint
                .accept_result(team.space, request, evidence.clone())
                .await
        } else {
            team.alice
                .endpoint
                .accept_request(team.space, request, evidence.clone())
                .await
        };
        assert_eq!(
            refused.unwrap_err().outcome(),
            Outcome::BurnConflictsAcceptanceContract
        );
    }
    team.coordinate_as(
        &team.alice,
        &team.a,
        Coordinate::AcceptanceAuthority {
            request,
            authority: team.carol.principal,
        },
    )
    .await;
    let key = rtk_crypto::KeyStore::signing_key(&*team.carol.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let signed = rtk_proto::Signed::sign(
        rtk_delivery::AcceptanceStatement {
            request,
            generation: Generation(1),
            authority: team.carol.principal,
            evidence,
            at: team.pki.now(),
        },
        &key,
    )
    .unwrap();
    for (name, body) in [
        ("rtk-sdk.acceptance", rtk_codec::to_vec(&signed).unwrap()),
        (
            "rtk-sdk.request-lifecycle",
            rtk_codec::to_vec(&ForgedLifecycle::Accept(signed)).unwrap(),
        ),
    ] {
        team = team
            .sequence_refused_control(name, body, Outcome::BurnConflictsAcceptanceContract)
            .await;
        for member in [&team.alice, &team.bob, &team.carol] {
            let snapshot = member
                .endpoint
                .request_snapshot(team.space, request)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                (snapshot.state, snapshot.accepted),
                (RequestState::OperationallyClosed, false)
            );
            assert!(
                member
                    .endpoint
                    .acceptance_evidence(team.space, request)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_acceptance_refuses_bystanders_at_every_receiver() {
    let team = Team::new(7940).await;
    let request = team.submit().await;
    team.complete(request).await;
    let key = rtk_crypto::KeyStore::signing_key(&*team.carol.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let signed = rtk_proto::Signed::sign(
        rtk_delivery::AcceptanceStatement {
            request,
            generation: Generation(1),
            authority: team.carol.principal,
            evidence: vec![AcceptanceEvidence::ArtifactHash([94; 32])],
            at: team.pki.now(),
        },
        &key,
    )
    .unwrap();
    let team = team
        .sequence_forged_control("rtk-sdk.acceptance", rtk_codec::to_vec(&signed).unwrap())
        .await;
    for member in [&team.alice, &team.bob, &team.carol] {
        assert!(
            !member
                .endpoint
                .request_snapshot(team.space, request)
                .await
                .unwrap()
                .unwrap()
                .accepted
        );
        assert!(
            member
                .endpoint
                .acceptance_evidence(team.space, request)
                .await
                .unwrap()
                .is_none()
        );
    }
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_acceptance_retains_its_sequenced_time_limit() {
    let team = Team::new(7950).await;
    let request = team.submit().await;
    team.complete(request).await;
    team.coordinate_as(
        &team.alice,
        &team.a,
        Coordinate::AcceptanceAuthority {
            request,
            authority: team.carol.principal,
        },
    )
    .await;
    let key = rtk_crypto::KeyStore::signing_key(&*team.carol.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let signed = rtk_proto::Signed::sign(
        rtk_delivery::AcceptanceStatement {
            request,
            generation: Generation(1),
            authority: team.carol.principal,
            evidence: vec![AcceptanceEvidence::ArtifactHash([95; 32])],
            at: team.pki.now().saturating_add(DurationMs::from_mins(2)),
        },
        &key,
    )
    .unwrap();
    team.sequence_forged_control("rtk-sdk.acceptance", rtk_codec::to_vec(&signed).unwrap())
        .await
        .close()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admin_executor_cannot_accept_work_without_the_requesters_nomination() {
    let team = Team::new(7770).await;
    let request = team.submit_as(&team.bob, &team.b).await;
    EffectRunner::new(team.alice.endpoint.clone())
        .claim(&team.a, team.space, request, Generation(1))
        .await
        .unwrap();
    let thread = team
        .alice
        .endpoint
        .space_info(team.space)
        .await
        .unwrap()
        .main_thread;
    let id = team
        .alice
        .endpoint
        .send_result(
            team.space,
            thread,
            request,
            ResultStatus::Completed,
            Vec::new(),
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let evidence = vec![AcceptanceEvidence::ArtifactHash([78; 32])];
    assert_eq!(
        team.alice
            .endpoint
            .accept_request(team.space, request, evidence.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let id = team
        .bob
        .endpoint
        .accept_request(team.space, request, evidence)
        .await
        .unwrap();
    team.through(team.b.wait_accepted(id, WAIT).await.unwrap())
        .await;
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_catch_up_uses_the_same_operational_close_and_acceptance_clock() {
    let mut team = Team::new(7720).await;
    let space = team.space;
    let request = team.submit().await;
    EffectRunner::new(team.bob.endpoint.clone())
        .claim(&team.b, space, request, Generation(1))
        .await
        .unwrap();
    team.through(team.bob.endpoint.space_info(space).await.unwrap().cursor)
        .await;
    team.c.close().await;
    let epoch = team.alice.endpoint.space_info(space).await.unwrap().epoch;
    let thread = team
        .alice
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let id = team
        .bob
        .endpoint
        .send_result(space, thread, request, ResultStatus::Completed, Vec::new())
        .await
        .unwrap();
    let seq = team.b.wait_accepted(id, WAIT).await.unwrap();
    through(&team.alice, space, seq).await;
    past(&team.alice, space, epoch).await;
    // An old endpoint has the result record but no lifecycle projection (§19 upgrade).
    let db = rusqlite::Connection::open(&team.bob.db).unwrap();
    let key = [space.as_bytes().as_slice(), request.as_bytes().as_slice()].concat();
    db.execute(
        "DELETE FROM sdk_records WHERE kind='request-lifecycle' AND key=?1",
        [key],
    )
    .unwrap();
    drop(db);
    assert_eq!(
        team.bob
            .endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap()
            .state,
        RequestState::OperationallyClosed
    );
    team.clock.advance(DurationMs::from_mins(5));
    let sent = team.broker.send_attempts();
    team.broker.refuse_sends(1, Outcome::EpochStale);
    let id = team
        .alice
        .endpoint
        .accept_request(
            space,
            request,
            vec![AcceptanceEvidence::ArtifactHash([76; 32])],
        )
        .await
        .unwrap();
    let accepted = running(&team.clock, team.a.wait_accepted(id, WAIT)).await;
    let seq = accepted.unwrap();
    assert!(team.broker.send_attempts() >= sent + 2);
    through(&team.bob, space, seq).await;
    team.clock.advance(DurationMs::from_mins(40));
    team.c = BrokerClient::start(team.carol.endpoint.clone(), team.broker.connector());
    team.c.connected(WAIT).await.unwrap();
    team.through(seq).await;
    for member in [&team.alice, &team.bob, &team.carol] {
        let snapshot = member
            .endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (snapshot.state, snapshot.accepted),
            (RequestState::Accepted, true)
        );
    }
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_slots_cover_the_subtree_until_proven_finished() {
    let team = Team::new(7832).await;
    common::permit_spend(&team.alice, &team.a, team.space).await;
    let endpoint = &team.alice.endpoint;
    let [root, left, leaf, right] = [1, 2, 3, 4].map(|n| BudgetId([n; 16]));
    endpoint
        .monetary_budget(Budget::Create {
            ledger: root,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 100,
            concurrency: 1,
        })
        .await
        .unwrap();
    for (parent, child, amount) in [(root, left, 40), (left, leaf, 25), (root, right, 30)] {
        endpoint
            .monetary_budget(Budget::Delegate {
                parent,
                child,
                amount,
                concurrency: 2,
            })
            .await
            .unwrap();
    }
    for ledger in [root, leaf, right] {
        endpoint
            .monetary_budget(Budget::Prices {
                ledger,
                prices: rtk_delivery::PriceTable {
                    version: Generation(1),
                    input_price: 1,
                    output_price: 2,
                },
            })
            .await
            .unwrap();
    }
    let first = team.submit().await;
    let second = team.submit().await;
    let third = team.submit().await;
    let reserve = |ledger, request| Budget::Reserve {
        ledger,
        space: team.space,
        request,
        input: rtk_delivery::CostInput {
            max_input: Some(4),
            max_output: Some(3),
            provider_output_cap: true,
            tool_cost: Some(0),
        },
    };
    for _ in 0..2 {
        endpoint
            .monetary_budget(reserve(leaf, first))
            .await
            .unwrap();
    }
    assert_eq!(
        endpoint
            .monetary_budget(Budget::ConfirmGenerationEnded {
                ledger: leaf,
                request: first
            })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    endpoint.begin_provider_usage(leaf, first).await.unwrap();
    assert_eq!(
        endpoint
            .begin_provider_usage(leaf, first)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    for command in [reserve(right, second), reserve(root, third)] {
        assert_eq!(
            endpoint
                .monetary_budget(command)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::BudgetDenied
        );
    }
    // Simulate the pre-counter schema with an outstanding reservation.
    rusqlite::Connection::open(&team.alice.db)
        .unwrap()
        .execute(
            "DELETE FROM sdk_records WHERE kind='monetary-subtree-in-flight' AND key=?1",
            [root.0.as_slice()],
        )
        .unwrap();
    let view = endpoint
        .monetary_budget(Budget::Cancel {
            ledger: leaf,
            request: first,
        })
        .await
        .unwrap();
    assert_eq!((view.reserved, view.settled, view.disputed), (0, 10, 10));
    assert_eq!(
        endpoint
            .monetary_budget(reserve(right, second))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BudgetDenied
    );
    let confirm = Budget::ConfirmGenerationEnded {
        ledger: leaf,
        request: first,
    };
    let ended = endpoint.monetary_budget(confirm.clone()).await.unwrap();
    assert_eq!(
        (ended.settled, ended.disputed, ended.headroom),
        (10, 10, 15)
    );
    let receipt = ended.generation_ended.unwrap();
    let statement = receipt.verify(&endpoint.device_key()).unwrap();
    assert_eq!(
        (statement.ledger, statement.request, statement.space),
        (leaf, first, team.space)
    );
    assert_eq!(
        (
            statement.operator,
            statement.device,
            statement.disputed_maximum
        ),
        (team.alice.principal, team.alice.device, 10)
    );
    // Rebuilding the missing root counter must exclude a confirmed stop.
    rusqlite::Connection::open(&team.alice.db)
        .unwrap()
        .execute(
            "DELETE FROM sdk_records WHERE kind='monetary-subtree-in-flight' AND key=?1",
            [root.0.as_slice()],
        )
        .unwrap();
    endpoint
        .monetary_budget(reserve(right, second))
        .await
        .unwrap();
    assert_eq!(
        endpoint
            .monetary_budget(confirm.clone())
            .await
            .unwrap()
            .generation_ended
            .as_ref(),
        Some(&receipt)
    );
    assert_eq!(
        endpoint
            .monetary_budget(reserve(root, third))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BudgetDenied
    );
    // Late usage may adjust money but must not free the sibling's slot.
    endpoint
        .settle_provider_usage(leaf, first, 3, 1)
        .await
        .unwrap();
    let view = endpoint
        .monetary_budget(Budget::Cancel {
            ledger: leaf,
            request: first,
        })
        .await
        .unwrap();
    assert_eq!((view.settled, view.disputed, view.headroom), (5, 0, 20));
    assert_eq!(
        endpoint
            .monetary_budget(confirm)
            .await
            .unwrap()
            .generation_ended,
        Some(receipt)
    );
    assert_eq!(
        endpoint
            .monetary_budget(reserve(root, third))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BudgetDenied
    );
    let id = endpoint
        .safety_control(
            team.space,
            SafetyCommand::Cancel {
                request: second,
                cleanup: Vec::new(),
                reason: "before dispatch".into(),
            },
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    assert_eq!(
        endpoint
            .begin_provider_usage(right, second)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let view = endpoint
        .monetary_budget(Budget::Cancel {
            ledger: right,
            request: second,
        })
        .await
        .unwrap();
    assert_eq!((view.settled, view.disputed, view.headroom), (0, 0, 30));
    endpoint
        .monetary_budget(reserve(root, third))
        .await
        .unwrap();
    assert_eq!(
        endpoint
            .monetary_budget(reserve(leaf, team.submit().await))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BudgetDenied
    );
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generation_stop_on_sqlite() {
    let pki = common::system_pki();
    generation_stop(&pki, &pki.sqlite_broker()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generation_stop_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    generation_stop(&pki, &broker).await;
}

async fn generation_stop<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    use rtk_delivery::{GenerationStop, SafetyView};
    let alice = Member::enroll(pki, 7891, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 7892, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let endpoint = &alice.endpoint;
    let a = BrokerClient::start(endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = common::direct_space(pki, &alice, &a, &bob).await;
    common::permit_spend(&alice, &a, space).await;
    let ledger = BudgetId([7; 16]);
    endpoint
        .monetary_budget(Budget::Create {
            ledger,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 30,
            concurrency: 1,
        })
        .await
        .unwrap();
    endpoint
        .monetary_budget(Budget::Prices {
            ledger,
            prices: rtk_delivery::PriceTable {
                version: Generation(1),
                input_price: 1,
                output_price: 2,
            },
        })
        .await
        .unwrap();
    for started in [false, true] {
        let (seq, request) = ask(pki, space, &alice, &alice, &a, bob.principal).await;
        through(&alice, space, seq).await;
        endpoint
            .monetary_budget(Budget::Reserve {
                ledger,
                space,
                request,
                input: rtk_delivery::CostInput {
                    max_input: Some(4),
                    max_output: Some(3),
                    provider_output_cap: true,
                    tool_cost: Some(0),
                },
            })
            .await
            .unwrap();
        if started {
            endpoint
                .begin_provider_usage(ledger, request)
                .await
                .unwrap();
        }
        let id = endpoint
            .safety_control(
                space,
                SafetyCommand::Cancel {
                    request,
                    cleanup: vec![],
                    reason: "stop generation".into(),
                },
            )
            .await
            .unwrap();
        let seq = a.wait_accepted(id, WAIT).await.unwrap();
        through(&alice, space, seq).await;
        through(&bob, space, seq).await;
        let report = async |member: &Member| {
            let Some(SafetyView::Cancellation(cancel)) =
                member.endpoint.cancellation(space, request).await.unwrap()
            else {
                panic!("expected cancellation");
            };
            cancel.local_generation
        };
        assert_eq!(report(&bob).await, None);
        assert_eq!(
            report(&alice).await,
            Some(if started {
                GenerationStop::Unknown
            } else {
                GenerationStop::Stopped
            })
        );
        if started {
            let waiting = endpoint.monetary_budget_view(ledger).await.unwrap();
            assert_eq!((waiting.reserved, waiting.headroom), (10, 20));
        } else {
            assert_eq!(
                endpoint
                    .begin_provider_usage(ledger, request)
                    .await
                    .unwrap_err()
                    .outcome(),
                Outcome::PolicyDenied
            );
        }
        let view = endpoint
            .monetary_budget(Budget::Cancel { ledger, request })
            .await
            .unwrap();
        if started {
            assert_eq!((view.settled, view.disputed, view.headroom), (10, 10, 20));
            let usage = endpoint
                .settle_provider_usage(ledger, request, 3, 1)
                .await
                .unwrap();
            assert_eq!((usage.settled, usage.disputed, usage.headroom), (5, 0, 25));
            // Final token counts establish cost, not when the provider stopped.
            assert_eq!(report(&alice).await, Some(GenerationStop::Unknown));
        } else {
            assert_eq!((view.settled, view.disputed, view.headroom), (0, 0, 30));
        }
    }
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_cancels_unstarted_reservations_and_only_reconciles_started_work() {
    let mut team = Team::new(7760).await;
    common::permit_spend(&team.alice, &team.a, team.space).await;
    let ledger = BudgetId([77; 16]);
    team.alice
        .endpoint
        .monetary_budget(Budget::Create {
            ledger,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 100,
            concurrency: 2,
        })
        .await
        .unwrap();
    team.alice
        .endpoint
        .monetary_budget(Budget::Prices {
            ledger,
            prices: rtk_delivery::PriceTable {
                version: Generation(1),
                input_price: 1,
                output_price: 1,
            },
        })
        .await
        .unwrap();
    let never_started = team.submit().await;
    let started = team.submit().await;
    // A stale ambiguity report with no reservation cannot mark a future call as started.
    team.alice
        .endpoint
        .monetary_budget(Budget::Ambiguous {
            ledger,
            request: never_started,
        })
        .await
        .unwrap();
    for request in [never_started, started] {
        team.alice
            .endpoint
            .monetary_budget(Budget::Reserve {
                ledger,
                space: team.space,
                request,
                input: rtk_delivery::CostInput {
                    max_input: Some(10),
                    max_output: Some(1),
                    provider_output_cap: true,
                    tool_cost: Some(0),
                },
            })
            .await
            .unwrap();
    }
    let before_start = team.alice.snapshot();
    team.alice
        .endpoint
        .begin_provider_usage(ledger, started)
        .await
        .unwrap();
    team.a.close().await;
    team.alice.reopen(&team.pki).await;
    let held = team
        .alice
        .endpoint
        .monetary_budget_view(ledger)
        .await
        .unwrap();
    assert_eq!((held.reserved, held.settled, held.disputed), (0, 22, 22));
    team.alice
        .endpoint
        .monetary_budget(Budget::Cancel {
            ledger,
            request: never_started,
        })
        .await
        .unwrap();
    let view = team
        .alice
        .endpoint
        .monetary_budget_view(ledger)
        .await
        .unwrap();
    assert_eq!(
        (view.reserved, view.settled, view.disputed, view.headroom),
        (0, 11, 11, 89)
    );
    assert_eq!(view.finite_overshoot_bound, Some(0));
    assert!(view.bound_requires_correct_prices_and_provider_output_limit);
    for _ in 0..2 {
        let view = team
            .alice
            .endpoint
            .settle_provider_usage(ledger, started, 4, 1)
            .await
            .unwrap();
        assert_eq!((view.settled, view.disputed, view.headroom), (5, 0, 95));
    }
    let db = rusqlite::Connection::open(&team.alice.db).unwrap();
    assert_eq!(
        db.query_row::<u32, _, _>(
            "SELECT count(*) FROM sdk_records WHERE kind='monetary-reservation'",
            [],
            |row| row.get(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        db.query_row::<u32, _, _>(
            "SELECT count(*) FROM sdk_records WHERE kind='monetary-reservation-retired'",
            [],
            |row| row.get(0)
        )
        .unwrap(),
        2
    );
    drop(db);
    // Absence of a start marker in a restored database is not evidence of no call.
    team.alice.restore(&team.pki, &before_start).await;
    let held = team
        .alice
        .endpoint
        .monetary_budget_view(ledger)
        .await
        .unwrap();
    assert_eq!((held.settled, held.disputed), (22, 22));
    assert_eq!(
        team.alice
            .endpoint
            .monetary_budget(Budget::Cancel {
                ledger,
                request: started
            })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    team.a = BrokerClient::start(team.alice.endpoint.clone(), team.broker.connector());
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bystanders_cannot_force_request_workflow_or_monetary_transitions() {
    let team = Team::new(7710).await;
    common::permit_spend(&team.alice, &team.a, team.space).await;
    let space = team.space;
    let request = team.submit().await;
    let runner = EffectRunner::new(team.bob.endpoint.clone());
    runner
        .claim(&team.b, space, request, Generation(1))
        .await
        .unwrap();
    let thread = team
        .alice
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let id = team
        .bob
        .endpoint
        .send_result(space, thread, request, ResultStatus::Completed, Vec::new())
        .await
        .unwrap();
    team.through(team.b.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let evidence = vec![AcceptanceEvidence::ArtifactHash([71; 32])];
    assert_eq!(
        team.carol
            .endpoint
            .accept_request(space, request, evidence.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        team.bob
            .endpoint
            .accept_request(space, request, evidence.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let id = team
        .alice
        .endpoint
        .coordinate(
            space,
            Coordinate::AcceptanceAuthority {
                request,
                authority: team.bob.principal,
            },
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let id = team
        .bob
        .endpoint
        .accept_request(space, request, evidence.clone())
        .await
        .unwrap();
    team.through(team.b.wait_accepted(id, WAIT).await.unwrap())
        .await;
    assert_eq!(
        team.carol
            .endpoint
            .dispute_request(space, request, "bystander".into(), false)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let id = team
        .alice
        .endpoint
        .dispute_request_with_evidence(
            space,
            request,
            "incorrect output".into(),
            evidence.clone(),
            false,
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    assert_eq!(
        team.carol
            .endpoint
            .dispute_request(space, request, "bystander".into(), true)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let id = team
        .bob
        .endpoint
        .dispute_request_with_evidence(
            space,
            request,
            "corrected output".into(),
            evidence.clone(),
            true,
        )
        .await
        .unwrap();
    team.through(team.b.wait_accepted(id, WAIT).await.unwrap())
        .await;
    for member in [&team.alice, &team.bob, &team.carol] {
        assert_eq!(
            member
                .endpoint
                .request_dispute_evidence(space, request, false)
                .await
                .unwrap(),
            evidence
        );
        assert_eq!(
            member
                .endpoint
                .request_dispute_evidence(space, request, true)
                .await
                .unwrap(),
            evidence
        );
    }
    let open = team.submit().await;
    assert_eq!(
        team.carol
            .endpoint
            .safety_control(
                space,
                SafetyCommand::Cancel {
                    request: open,
                    cleanup: Vec::new(),
                    reason: "bystander".into()
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let workflow = RequestId::from_bytes([73; 16]);
    let id = team
        .alice
        .endpoint
        .coordinate(
            space,
            Coordinate::CreateWorkflow {
                workflow,
                steps: vec![rtk_delivery::WorkflowStep {
                    request: open,
                    effect_class: rtk_types::EffectClass::E1,
                    compensation: None,
                    dependencies: Default::default(),
                }],
            },
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    assert_eq!(
        team.carol
            .endpoint
            .coordinate(
                space,
                Coordinate::CancelWorkflow {
                    workflow,
                    request: open
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let ledger = BudgetId([74; 16]);
    for member in [&team.alice, &team.carol] {
        member
            .endpoint
            .monetary_budget(Budget::Create {
                ledger,
                mode: BudgetMode::Strict,
                control: CredentialControl::Controlled,
                ceiling: 10,
                concurrency: 2,
            })
            .await
            .unwrap();
        member
            .endpoint
            .monetary_budget(Budget::Prices {
                ledger,
                prices: rtk_delivery::PriceTable {
                    version: Generation(1),
                    input_price: 1,
                    output_price: 1,
                },
            })
            .await
            .unwrap();
    }
    let cost = rtk_delivery::CostInput {
        max_input: Some(10),
        max_output: Some(1),
        provider_output_cap: true,
        tool_cost: Some(0),
    };
    assert_eq!(
        team.carol
            .endpoint
            .monetary_budget(Budget::Reserve {
                ledger,
                space,
                request: open,
                input: cost
            })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        team.alice
            .endpoint
            .monetary_budget(Budget::Reserve {
                ledger,
                space,
                request: open,
                input: cost
            })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BudgetDenied
    );
    let missing = BudgetId([75; 16]);
    team.alice
        .endpoint
        .monetary_budget(Budget::Create {
            ledger: missing,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 100,
            concurrency: 1,
        })
        .await
        .unwrap();
    assert_eq!(
        team.alice
            .endpoint
            .monetary_budget(Budget::Reserve {
                ledger: missing,
                space,
                request: open,
                input: cost
            })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BudgetUnboundable
    );
    let capability = team
        .alice
        .endpoint
        .request_capability(space, "send".into(), DurationMs::from_hours(2))
        .await
        .unwrap();
    let (id, child) = team
        .alice
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: team.pki.now().saturating_add(DurationMs::from_hours(2)),
            parent: Some(open),
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    // The original request records predate cancellation indexes. Upgrade must discover
    // existing child edges before applying a parent cancellation (§14.4, §19).
    let db = rusqlite::Connection::open(&team.alice.db).unwrap();
    db.execute("DELETE FROM sdk_records WHERE kind IN ('cancellation-request','cancellation-child','cancellation-row-schema-v1')", []).unwrap();
    drop(db);
    let id = team
        .alice
        .endpoint
        .safety_control(
            space,
            SafetyCommand::Cancel {
                request: open,
                cleanup: Vec::new(),
                reason: "no executor started".into(),
            },
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    for member in [&team.alice, &team.bob, &team.carol] {
        assert_eq!(
            member
                .endpoint
                .request_snapshot(space, open)
                .await
                .unwrap()
                .unwrap()
                .state,
            RequestState::OperationallyClosed
        );
    }
    for member in [&team.alice, &team.bob, &team.carol] {
        assert_eq!(
            member
                .endpoint
                .request_snapshot(space, child)
                .await
                .unwrap()
                .unwrap()
                .state,
            RequestState::OperationallyClosed
        );
    }
    team.clock.advance(rtk_delivery::ACCEPTANCE_DEADLINE);
    team.clock.advance(rtk_delivery::DISPUTE_WINDOW);
    team.alice
        .endpoint
        .request_snapshot(space, child)
        .await
        .unwrap();
    let closed = team
        .alice
        .endpoint
        .request_snapshot(space, open)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (closed.state, closed.accepted),
        (RequestState::DisputeClosed, false)
    );
    let key = [space.as_bytes().as_slice(), open.as_bytes().as_slice()].concat();
    let db = rusqlite::Connection::open(&team.alice.db).unwrap();
    assert_eq!(
        db.query_row::<u32, _, _>(
            "SELECT count(*) FROM sdk_records WHERE kind='cancellation-request' AND key=?1",
            [&key],
            |row| row.get(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        db.query_row::<u32, _, _>(
            "SELECT count(*) FROM sdk_records WHERE kind='cancellation-request-retired' AND key=?1",
            [&key],
            |row| row.get(0)
        )
        .unwrap(),
        1
    );
    drop(db);
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handling_retries_reach_quarantine_after_exhausting_the_senders_wake_bucket() {
    let mut team = Team::new(7800).await;
    team.b.close().await;
    team.bob
        .reopen_with_wake(
            &team.pki,
            rtk_sdk::WakeLimits {
                per_sender: 1,
                per_recipient: 64,
                window: DurationMs::from_secs(60),
            },
        )
        .await;
    team.b = BrokerClient::start(team.bob.endpoint.clone(), team.broker.connector());
    team.b.connected(WAIT).await.unwrap();
    let (request, message) = exhaust_handling(&team, &team.alice, &team.a).await;
    let closed = eventually(&team.alice.endpoint, || async {
        team.alice
            .endpoint
            .request_snapshot(team.space, request)
            .await
            .unwrap()
            .unwrap()
            .state
            == RequestState::OperationallyClosed
    });
    running(&team.clock, closed).await;
    // The executor derives a signal from the quarantine (§13.3), and the sender is shown it.
    let quarantine = |views: Vec<rtk_sdk::ReputationView>| {
        views
            .into_iter()
            .map(|view| {
                assert!(!view.evidence_unavailable);
                (view.signal.subject, view.signal.kind, view.signal.evidence)
            })
            .collect::<Vec<_>>()
    };
    let expected = vec![(
        team.alice.principal,
        rtk_sdk::SignalKind::Quarantine,
        message,
    )];
    assert_eq!(
        quarantine(
            team.bob
                .endpoint
                .reputation_observations(None)
                .await
                .unwrap()
        ),
        expected
    );
    let told = eventually(&team.alice.endpoint, || async {
        quarantine(
            team.alice
                .endpoint
                .reputation_observations(None)
                .await
                .unwrap(),
        ) == expected
    });
    running(&team.clock, told).await;
    assert!(
        team.carol
            .endpoint
            .reputation_observations(None)
            .await
            .unwrap()
            .is_empty(),
        "nobody else is told"
    );
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_retries_survive_crashes_quarantine_and_redrive_on_the_executor() {
    let mut team = Team::new(7730).await;
    let space = team.space;
    retry::set_retry_policy(&team.bob, rtk_delivery::RetryPolicy::webhook(4, 2).unwrap());
    let request = team.submit().await;
    let message = team
        .alice
        .endpoint
        .request_trace_message(request)
        .await
        .unwrap();
    EffectRunner::new(team.bob.endpoint.clone())
        .claim(&team.b, space, request, Generation(1))
        .await
        .unwrap();
    assert_eq!(
        team.bob
            .endpoint
            .next_dispatch()
            .await
            .unwrap()
            .unwrap()
            .message,
        message
    );
    assert_eq!(
        team.bob
            .endpoint
            .report_handling(space, request, Generation(1), Some(Outcome::Failed))
            .await
            .unwrap()
            .state(),
        rtk_delivery::DeliveryState::RetryPending
    );
    team.clock.advance(DurationMs::from_secs(5));
    assert_eq!(
        team.bob
            .endpoint
            .next_dispatch()
            .await
            .unwrap()
            .unwrap()
            .message,
        message
    );
    // A crash after begin is itself the second failed handling attempt.
    team.b.close().await;
    team.bob.reopen(&team.pki).await;
    let row = team
        .bob
        .endpoint
        .request_delivery(space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.state(), row.failed_attempts()),
        (rtk_delivery::DeliveryState::Quarantined, 2)
    );
    team.b = BrokerClient::start(team.bob.endpoint.clone(), team.broker.connector());
    team.b.connected(WAIT).await.unwrap();
    let id = team
        .bob
        .endpoint
        .redrive_request(space, request)
        .await
        .unwrap();
    let accepted = running(&team.clock, team.b.wait_accepted(id, WAIT)).await;
    team.through(accepted.unwrap()).await;
    assert_eq!(
        team.bob
            .endpoint
            .next_dispatch()
            .await
            .unwrap()
            .unwrap()
            .message,
        message
    );
    // A recovery closure queued after redrive would incorrectly close this fresh attempt.
    let thread = team
        .bob
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let barrier = team
        .bob
        .endpoint
        .send_text(space, thread, "redrive sequencing barrier".into())
        .await
        .unwrap();
    let accepted = running(&team.clock, team.b.wait_accepted(barrier, WAIT)).await;
    team.through(accepted.unwrap()).await;
    for member in [&team.alice, &team.bob, &team.carol] {
        assert_eq!(
            member
                .endpoint
                .request_snapshot(space, request)
                .await
                .unwrap()
                .unwrap()
                .state,
            RequestState::Submitted
        );
    }
    assert_eq!(
        team.bob
            .endpoint
            .report_handling(space, request, Generation(1), Some(Outcome::Failed))
            .await
            .unwrap()
            .state(),
        rtk_delivery::DeliveryState::Quarantined
    );
    let closed = eventually(&team.alice.endpoint, || async {
        team.alice
            .endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap()
            .state
            == RequestState::OperationallyClosed
    });
    running(&team.clock, closed).await;
    assert_eq!(
        team.alice
            .endpoint
            .redrive_request(space, request)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let id = team
        .bob
        .endpoint
        .redrive_request(space, request)
        .await
        .unwrap();
    let accepted = running(&team.clock, team.b.wait_accepted(id, WAIT)).await;
    team.through(accepted.unwrap()).await;
    assert_eq!(
        team.bob
            .endpoint
            .next_dispatch()
            .await
            .unwrap()
            .unwrap()
            .message,
        message
    );
    team.bob
        .endpoint
        .report_handling(space, request, Generation(1), None)
        .await
        .unwrap();
    let db = rusqlite::Connection::open(&team.bob.db).unwrap();
    assert_eq!(
        db.query_row::<u32, _, _>(
            "SELECT count(*) FROM sdk_records WHERE kind='delivery-handling'",
            [],
            |row| row.get(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        db.query_row::<u32, _, _>(
            "SELECT count(*) FROM sdk_records WHERE kind='delivery-handling-retired'",
            [],
            |row| row.get(0)
        )
        .unwrap(),
        1
    );
    drop(db);
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_stored_copy_is_quarantined_without_blocking_a_later_message() {
    let team = Team::new(7740).await;
    let space = team.space;
    retry::set_retry_policy(&team.bob, rtk_delivery::RetryPolicy::webhook(4, 2).unwrap());
    let bad = team.submit().await;
    let good = team.submit().await;
    let bad = team
        .alice
        .endpoint
        .request_trace_message(bad)
        .await
        .unwrap();
    let good = team
        .alice
        .endpoint
        .request_trace_message(good)
        .await
        .unwrap();
    let key = [space.as_bytes().as_slice(), &bad.seq.0.to_be_bytes()].concat();
    let db = rusqlite::Connection::open(&team.bob.db).unwrap();
    db.execute(
        "INSERT OR REPLACE INTO sdk_records(kind,key,value) VALUES('copy',?1,?2)",
        rusqlite::params![key, vec![255u8]],
    )
    .unwrap();
    drop(db);
    assert_eq!(
        team.bob
            .endpoint
            .next_dispatch()
            .await
            .unwrap()
            .unwrap()
            .message,
        good
    );
    assert_eq!(
        team.bob
            .endpoint
            .inbox_entry(bad)
            .await
            .unwrap()
            .unwrap()
            .state,
        rtk_sdk::InboxState::Pending
    );
    team.clock.advance(DurationMs::from_secs(5));
    assert!(team.bob.endpoint.next_dispatch().await.unwrap().is_none());
    assert_eq!(
        team.bob
            .endpoint
            .inbox_entry(bad)
            .await
            .unwrap()
            .unwrap()
            .state,
        rtk_sdk::InboxState::Held(Outcome::Failed)
    );
    team.close().await;
}

async fn fork_input(team: &Team) -> rtk_sdk::Compose {
    let source = team
        .alice
        .endpoint
        .create_space(
            team.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let id = team
        .alice
        .endpoint
        .publish_authority(
            source,
            team.alice.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(
                    [
                        "send",
                        "read",
                        "project",
                        "declassify",
                        "space:admin",
                        "invite",
                        "admit",
                        "claim",
                        "request:root",
                        "grant:issue",
                        "wake:normal",
                    ]
                    .into_iter()
                    .map(|right| rtk_policy::Right::new(right).unwrap())
                    .collect(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let thread = team
        .alice
        .endpoint
        .space_info(source)
        .await
        .unwrap()
        .main_thread;
    let id = team
        .alice
        .endpoint
        .publish_derivative_consent(source, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let mut compose = rtk_sdk::Compose::new(
        source,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "fork source".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.project = rtk_proto::DerivativeValue::Allow;
    compose.derivative_policy.cross_post = rtk_proto::DerivativeValue::Allow;
    compose
}

async fn fork_copy(team: &Team, reference: rtk_types::MessageRef, floor: u64) -> SpaceId {
    team.alice
        .endpoint
        .fork_space(
            vec![reference],
            team.pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::space_management::CreationOptions {
                name: "bounded fork".into(),
                policy: None,
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                default_burn: None,
                retention: (floor > 0).then(|| {
                    rtk_types::RetentionClass::new(
                        DurationMs::from_secs(floor),
                        Some(DurationMs::from_days(30)),
                    )
                    .unwrap()
                }),
                group: rtk_mls::GroupPolicy::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
            false,
        )
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_never_uploaded_fork_copy_is_bounded_and_releases_later_sends() {
    let team = Team::new(7750).await;
    retry::set_retry_policy(
        &team.alice,
        rtk_delivery::RetryPolicy::webhook(4, 2).unwrap(),
    );
    let mut compose = fork_input(&team).await;
    let source = compose.space;
    let blobs = common::blobs::Blobs::start(&team.pki).await;
    let attachment = team
        .alice
        .endpoint
        .prepare_attachment(
            source,
            std::io::Cursor::new(vec![72; 4096]),
            "copy.txt".into(),
            "text/plain".into(),
            8192,
            &blobs,
        )
        .await
        .unwrap();
    compose.attachments.push(attachment);
    let id = team.alice.endpoint.send(compose).await.unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let reference = team.alice.endpoint.sent_ref(id).await.unwrap();
    let destination = fork_copy(&team, reference, 0).await;
    let thread = team
        .alice
        .endpoint
        .space_info(destination)
        .await
        .unwrap()
        .main_thread;
    let later = team
        .alice
        .endpoint
        .send_text(destination, thread, "after bad fork copy".into())
        .await
        .unwrap();
    assert!(
        team.alice
            .endpoint
            .complete_held_files(destination, 1, &blobs)
            .await
            .is_err()
    );
    team.clock.advance(DurationMs::from_secs(5));
    assert!(
        team.alice
            .endpoint
            .complete_held_files(destination, 1, &blobs)
            .await
            .is_err()
    );
    team.a.flush();
    let accepted = running(&team.clock, team.a.wait_accepted(later, WAIT)).await;
    accepted.unwrap();
    let db = rusqlite::Connection::open(&team.alice.db).unwrap();
    assert_eq!(
        db.query_row::<u32, _, _>(
            "SELECT count(*) FROM sdk_records WHERE kind='fork-attachments-pending'",
            [],
            |row| row.get(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        db.query_row::<u32, _, _>(
            "SELECT count(*) FROM sdk_records WHERE kind='fork-copy-quarantine'",
            [],
            |row| row.get(0)
        )
        .unwrap(),
        1
    );
    drop(db);
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clock_behind_the_sequencer_can_preview_and_accept_a_closed_request() {
    for busy in [false, true] {
        acceptance_clock_skew(-500, busy).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clock_ahead_of_the_sequencer_keeps_the_lifecycle_acceptance_allowance() {
    for busy in [false, true] {
        acceptance_clock_skew(500, busy).await;
    }
}

/// The first try to send the acceptance is refused, by a busy broker or because another commit came
/// first. Each has a wait of its own, and both pass by the clock of the one who accepts.
async fn acceptance_clock_skew(offset_millis: i64, busy: bool) {
    let mut team = Team::new(7780).await;
    let recorded = team.alice.endpoint.device_state().await.unwrap().statement;
    team.a.close().await;
    let local_clock = rtk_env::ManualClock::new(team.pki.now());
    let mut config = team.pki.config(team.alice.keystore.clone(), 17780);
    config.clock = Arc::new(local_clock.clone());
    team.alice.endpoint = rtk_sdk::Endpoint::open(
        rtk_store::EndpointStore::open(&team.alice.db).unwrap(),
        config,
    )
    .await
    .unwrap();
    let challenge = team.alice.endpoint.startup_challenge().await.unwrap();
    let evidence = rtk_proto::Signed::sign(
        rtk_sdk::StartupEvidence {
            device: recorded.device,
            nonce: challenge.nonce,
            generation: recorded.generation,
            at: team.pki.now(),
            epochs: recorded
                .epochs
                .into_iter()
                .map(|(space, epoch)| rtk_sdk::EpochObservation {
                    space,
                    epoch,
                    queued_handshakes: 0,
                })
                .collect(),
        },
        &team.pki.broker,
    )
    .unwrap();
    team.alice
        .endpoint
        .synchronize_startup(evidence, Vec::new())
        .await
        .unwrap();
    team.a = BrokerClient::start(team.alice.endpoint.clone(), team.broker.connector());
    team.a.connected(WAIT).await.unwrap();
    // Both clocks retain valid credentials within the existing five-minute allowance.
    team.clock.advance(DurationMs::from_secs(1));
    local_clock.advance(DurationMs::from_secs(1));
    let request = team.submit().await;
    team.complete(request).await;
    local_clock.set(rtk_types::Timestamp::from_millis(
        team.pki
            .now()
            .as_millis()
            .checked_add_signed(offset_millis)
            .unwrap(),
    ));
    assert_eq!(
        team.alice
            .endpoint
            .request_snapshot(team.space, request)
            .await
            .unwrap()
            .unwrap()
            .state,
        RequestState::OperationallyClosed
    );
    let sent = team.broker.send_attempts();
    if busy {
        team.broker.overload_sends(1, false);
    } else {
        team.broker.refuse_sends(1, Outcome::EpochStale);
    }
    let id = team
        .alice
        .endpoint
        .accept_request(
            team.space,
            request,
            vec![AcceptanceEvidence::ArtifactHash([79; 32])],
        )
        .await
        .unwrap();
    // It was previewed and signed with the clocks exactly that far apart.
    let accepted = running(&local_clock, team.a.wait_accepted(id, WAIT)).await;
    team.through(accepted.unwrap()).await;
    assert!(team.broker.send_attempts() >= sent + 2);
    for member in [&team.alice, &team.bob, &team.carol] {
        let snapshot = member
            .endpoint
            .request_snapshot(team.space, request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (snapshot.state, snapshot.accepted),
            (RequestState::Accepted, true)
        );
    }
    team.close().await;
}

/// PRD §6.5, §25 C1: the requester's deployment chooses how long a request can be accepted and
/// disputed, and every member counts those windows, not its own.
#[tokio::test]
async fn every_member_counts_the_windows_the_requester_chose() {
    let team = Team::new(177).await;
    let (acceptance, dispute) = (DurationMs::from_days(2), DurationMs::from_days(3));
    team.alice
        .endpoint
        .configure_operational_defaults(rtk_types::OperationalDefaults {
            acceptance_deadline: acceptance,
            dispute_window: dispute,
            ..Default::default()
        })
        .await
        .unwrap();
    let request = team.submit().await;
    team.complete(request).await;
    for (waited, state) in [
        (DurationMs::ZERO, RequestState::OperationallyClosed),
        (acceptance, RequestState::Lapsed),
        (dispute, RequestState::DisputeClosed),
    ] {
        team.clock.advance(waited);
        for member in [&team.alice, &team.bob, &team.carol] {
            let seen = member.endpoint.request_snapshot(team.space, request).await;
            assert_eq!(seen.unwrap().unwrap().state, state);
        }
    }
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_workflow_owner_can_attest_completed_compensation() {
    use rtk_delivery::{CoordinationView, WorkflowStep, WorkflowStepState};
    let mut team = Team::new(7790).await;
    let root = team.submit().await;
    let undo = team.submit().await;
    let workflow = RequestId::from_bytes([80; 16]);
    team.coordinate_as(
        &team.alice,
        &team.a,
        Coordinate::CreateWorkflow {
            workflow,
            steps: vec![
                WorkflowStep {
                    request: root,
                    effect_class: rtk_types::EffectClass::E1,
                    compensation: Some(undo),
                    dependencies: Default::default(),
                },
                WorkflowStep {
                    request: undo,
                    effect_class: rtk_types::EffectClass::E1,
                    compensation: None,
                    dependencies: [root].into(),
                },
            ],
        },
    )
    .await;
    let runner = EffectRunner::new(team.bob.endpoint.clone());
    let thread = team
        .alice
        .endpoint
        .space_info(team.space)
        .await
        .unwrap()
        .main_thread;
    for request in [root, undo] {
        runner
            .claim(&team.b, team.space, request, Generation(1))
            .await
            .unwrap();
        team.coordinate_as(
            &team.bob,
            &team.b,
            Coordinate::BeginStep {
                workflow,
                request,
                generation: Generation(1),
                resume: false,
            },
        )
        .await;
        let id = team
            .bob
            .endpoint
            .send_result(
                team.space,
                thread,
                request,
                ResultStatus::Completed,
                Vec::new(),
            )
            .await
            .unwrap();
        team.through(team.b.wait_accepted(id, WAIT).await.unwrap())
            .await;
        team.coordinate_as(
            &team.bob,
            &team.b,
            Coordinate::FinishStep {
                workflow,
                request,
                generation: Generation(1),
                outcome: None,
            },
        )
        .await;
        if request == root {
            team.coordinate_as(
                &team.alice,
                &team.a,
                Coordinate::CancelWorkflow {
                    workflow,
                    request: root,
                },
            )
            .await;
        }
    }
    // The command is otherwise valid, so another request-owner guard cannot mask this one.
    team = team
        .sequence_forged_control(
            "rtk-sdk.coordination",
            rtk_codec::to_vec(&Coordinate::Compensated {
                workflow,
                request: root,
            })
            .unwrap(),
        )
        .await;
    assert_eq!(
        team.carol
            .endpoint
            .coordinate(
                team.space,
                Coordinate::Compensated {
                    workflow,
                    request: root
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let CoordinationView::Workflow(graph) = team
        .carol
        .endpoint
        .coordination(team.space, workflow)
        .await
        .unwrap()
    else {
        panic!("workflow");
    };
    assert_eq!(graph.state(root), Some(WorkflowStepState::Cancelling));
    team.coordinate_as(
        &team.alice,
        &team.a,
        Coordinate::Compensated {
            workflow,
            request: root,
        },
    )
    .await;
    let CoordinationView::Workflow(graph) = team
        .carol
        .endpoint
        .coordination(team.space, workflow)
        .await
        .unwrap()
    else {
        panic!("workflow");
    };
    assert_eq!(graph.state(root), Some(WorkflowStepState::Compensated));
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ambiguity_report_after_recovery_prevents_refund_and_survives_restore() {
    let mut team = Team::new(7810).await;
    common::permit_spend(&team.alice, &team.a, team.space).await;
    let request = team.submit().await;
    let ledger = BudgetId([81; 16]);
    for command in [
        Budget::Create {
            ledger,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 100,
            concurrency: 1,
        },
        Budget::Prices {
            ledger,
            prices: rtk_delivery::PriceTable {
                version: Generation(1),
                input_price: 1,
                output_price: 1,
            },
        },
        Budget::Reserve {
            ledger,
            space: team.space,
            request,
            input: rtk_delivery::CostInput {
                max_input: Some(10),
                max_output: Some(1),
                provider_output_cap: true,
                tool_cost: Some(0),
            },
        },
    ] {
        team.alice.endpoint.monetary_budget(command).await.unwrap();
    }
    team.a.close().await;
    team.alice.reopen(&team.pki).await;
    let before_report = team.alice.snapshot();
    for _ in 0..2 {
        let view = team
            .alice
            .endpoint
            .monetary_budget(Budget::Ambiguous { ledger, request })
            .await
            .unwrap();
        assert_eq!(
            (view.reserved, view.settled, view.disputed, view.headroom),
            (0, 11, 11, 89)
        );
    }
    let view = team
        .alice
        .endpoint
        .monetary_budget(Budget::Cancel { ledger, request })
        .await
        .unwrap();
    assert_eq!((view.settled, view.disputed, view.headroom), (11, 11, 89));
    // Restoring the pre-report database must not erase the trusted ambiguity statement.
    team.alice.restore(&team.pki, &before_report).await;
    assert_eq!(
        team.alice
            .endpoint
            .monetary_budget(Budget::Cancel { ledger, request })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    let view = team
        .alice
        .endpoint
        .monetary_budget_view(ledger)
        .await
        .unwrap();
    assert_eq!((view.settled, view.disputed, view.headroom), (11, 11, 89));
    team.a = BrokerClient::start(team.alice.endpoint.clone(), team.broker.connector());
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_redrive_restores_the_dead_letter_and_can_be_retried() {
    let mut team = Team::new(7810).await;
    retry::set_retry_policy(&team.bob, rtk_delivery::RetryPolicy::webhook(4, 2).unwrap());
    let request = team.submit().await;
    let runner = EffectRunner::new(team.bob.endpoint.clone());
    runner
        .claim(&team.b, team.space, request, Generation(1))
        .await
        .unwrap();
    for _ in 0..2 {
        assert!(team.bob.endpoint.next_dispatch().await.unwrap().is_some());
        team.bob
            .endpoint
            .report_handling(team.space, request, Generation(1), Some(Outcome::Failed))
            .await
            .unwrap();
        team.clock.advance(DurationMs::from_secs(5));
    }
    let closed = eventually(&team.alice.endpoint, || async {
        team.alice
            .endpoint
            .request_snapshot(team.space, request)
            .await
            .unwrap()
            .unwrap()
            .state
            == RequestState::OperationallyClosed
    });
    running(&team.clock, closed).await;
    let quarantined_at = team
        .bob
        .endpoint
        .request_delivery(team.space, request)
        .await
        .unwrap()
        .unwrap()
        .quarantine()
        .unwrap()
        .quarantined_at;
    team.b.close().await;
    let redrive = team
        .bob
        .endpoint
        .redrive_request(team.space, request)
        .await
        .unwrap();
    team.clock
        .advance(rtk_sdk::CLAIM_LEASE.saturating_add(DurationMs::from_secs(1)));
    team.b = BrokerClient::start(team.bob.endpoint.clone(), team.broker.connector());
    team.b.connected(WAIT).await.unwrap();
    let refused = running(&team.clock, team.b.wait_accepted(redrive, WAIT)).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::Fenced);
    assert!(team.bob.endpoint.next_dispatch().await.unwrap().is_none());
    let row = team
        .bob
        .endpoint
        .request_delivery(team.space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.state(), row.failed_attempts()),
        (rtk_delivery::DeliveryState::DeadLettered, 2)
    );
    assert_eq!(row.dead_letter().unwrap().dead_lettered_at, quarantined_at);
    team.bob
        .endpoint
        .apply_feeds(team.pki.feeds(2))
        .await
        .unwrap();
    let claim = runner.claim(&team.b, team.space, request, Generation(2));
    running(&team.clock, claim).await.unwrap();
    let redrive = team
        .bob
        .endpoint
        .redrive_request(team.space, request)
        .await
        .unwrap();
    let accepted = running(&team.clock, team.b.wait_accepted(redrive, WAIT)).await;
    team.through(accepted.unwrap()).await;
    let dispatched = team.bob.endpoint.next_dispatch().await.unwrap().unwrap();
    assert_eq!(dispatched.message, row.item().message);
    team.bob
        .endpoint
        .report_handling(team.space, request, Generation(2), None)
        .await
        .unwrap();
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupt_handling_and_closure_rows_do_not_block_recovery_or_dispatch() {
    let mut team = Team::new(7820).await;
    retry::set_retry_policy(&team.bob, rtk_delivery::RetryPolicy::webhook(4, 2).unwrap());
    let bad = team.submit().await;
    let recovering = team.submit().await;
    let later = team.submit().await;
    let bad = team
        .alice
        .endpoint
        .request_trace_message(bad)
        .await
        .unwrap();
    let later = team
        .alice
        .endpoint
        .request_trace_message(later)
        .await
        .unwrap();
    EffectRunner::new(team.bob.endpoint.clone())
        .claim(&team.b, team.space, recovering, Generation(1))
        .await
        .unwrap();
    team.bob
        .endpoint
        .begin_handling(team.space, recovering)
        .await
        .unwrap();
    team.bob
        .endpoint
        .report_handling(team.space, recovering, Generation(1), Some(Outcome::Failed))
        .await
        .unwrap();
    team.clock.advance(DurationMs::from_secs(5));
    team.bob
        .endpoint
        .begin_handling(team.space, recovering)
        .await
        .unwrap();
    team.b.close().await;
    let db = rusqlite::Connection::open(&team.bob.db).unwrap();
    let key = [team.space.as_bytes().as_slice(), &bad.seq.0.to_be_bytes()].concat();
    for kind in ["delivery-handling", "handling-close-pending"] {
        db.execute(
            "INSERT OR REPLACE INTO sdk_records(kind,key,value) VALUES(?1,?2,?3)",
            rusqlite::params![kind, key, vec![255u8]],
        )
        .unwrap();
    }
    // Decodable rows with missing referenced data are isolated too.
    db.execute(
        "INSERT INTO sdk_records(kind,key,value) VALUES('handling-close-pending',?1,?2)",
        rusqlite::params![
            vec![0u8],
            rtk_codec::to_vec(&(team.space, RequestId::from_bytes([82; 16]), Outcome::Failed))
                .unwrap()
        ],
    )
    .unwrap();
    drop(db);
    team.bob.reopen(&team.pki).await;
    let row = team
        .bob
        .endpoint
        .request_delivery(team.space, recovering)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (row.state(), row.failed_attempts()),
        (rtk_delivery::DeliveryState::Quarantined, 2)
    );
    team.b = BrokerClient::start(team.bob.endpoint.clone(), team.broker.connector());
    team.b.connected(WAIT).await.unwrap();
    let closed = eventually(&team.alice.endpoint, || async {
        team.alice
            .endpoint
            .request_snapshot(team.space, recovering)
            .await
            .unwrap()
            .unwrap()
            .state
            == RequestState::OperationallyClosed
    });
    running(&team.clock, closed).await;
    assert_eq!(
        team.bob
            .endpoint
            .next_dispatch()
            .await
            .unwrap()
            .unwrap()
            .message,
        later
    );
    assert!(team.bob.endpoint.next_dispatch().await.unwrap().is_none());
    team.close().await;
}

#[derive(serde::Serialize)]
enum ForgedLifecycle {
    Accept(rtk_proto::Signed<rtk_delivery::AcceptanceStatement>),
    DisputeEvidence {
        request: RequestId,
        reason: String,
        evidence: Vec<AcceptanceEvidence>,
        resolve: bool,
    },
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_sequenced_bystander_acceptance_and_dispute_are_refused_by_every_receiver() {
    let mut team = Team::new(7830).await;
    let request = team.submit().await;
    team.complete(request).await;
    let key = rtk_crypto::KeyStore::signing_key(&*team.carol.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let evidence = vec![AcceptanceEvidence::ArtifactHash([83; 32])];
    for change in [
        ForgedLifecycle::Accept(
            rtk_proto::Signed::sign(
                rtk_delivery::AcceptanceStatement {
                    request,
                    generation: Generation(1),
                    authority: team.carol.principal,
                    evidence: evidence.clone(),
                    at: team.pki.now(),
                },
                &key,
            )
            .unwrap(),
        ),
        ForgedLifecycle::DisputeEvidence {
            request,
            reason: "forged dispute".into(),
            evidence,
            resolve: false,
        },
    ] {
        team = team
            .sequence_forged_control(
                "rtk-sdk.request-lifecycle",
                rtk_codec::to_vec(&change).unwrap(),
            )
            .await;
        for member in [&team.alice, &team.bob, &team.carol] {
            let snapshot = member
                .endpoint
                .request_snapshot(team.space, request)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                (snapshot.state, snapshot.accepted),
                (RequestState::OperationallyClosed, false)
            );
            assert!(
                member
                    .endpoint
                    .request_dispute_evidence(team.space, request, false)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_sequenced_bystander_cancellation_is_refused_by_every_receiver() {
    let mut team = Team::new(7840).await;
    let request = team.submit().await;
    team = team
        .sequence_forged_control(
            "rtk-sdk.safety",
            rtk_codec::to_vec(&SafetyCommand::Cancel {
                request,
                cleanup: Vec::new(),
                reason: "forged cancellation".into(),
            })
            .unwrap(),
        )
        .await;
    for member in [&team.alice, &team.bob, &team.carol] {
        assert_eq!(
            member
                .endpoint
                .request_snapshot(team.space, request)
                .await
                .unwrap()
                .unwrap()
                .state,
            RequestState::Submitted
        );
        assert!(
            member
                .endpoint
                .cancellation(team.space, request)
                .await
                .unwrap()
                .is_none()
        );
    }
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_acceptance_uses_the_device_set_at_its_sequenced_time() {
    let mut team = Team::new(7850).await;
    let request = team.submit().await;
    EffectRunner::new(team.bob.endpoint.clone())
        .claim(&team.b, team.space, request, Generation(1))
        .await
        .unwrap();
    let thread = team
        .bob
        .endpoint
        .space_info(team.space)
        .await
        .unwrap()
        .main_thread;
    let id = team
        .bob
        .endpoint
        .send_result(
            team.space,
            thread,
            request,
            ResultStatus::Completed,
            Vec::new(),
        )
        .await
        .unwrap();
    team.through(team.b.wait_accepted(id, WAIT).await.unwrap())
        .await;
    // Bob receives the acceptance immediately; its sender loses the acknowledgment and
    // Carol catches up only after learning of a later device removal (§6.5, §10.1).
    team.a.close().await;
    team.c.close().await;
    // Ordinary content from the same device must still face current admission checks.
    let text_id = team
        .alice
        .endpoint
        .send_text(team.space, thread, "ordinary content".into())
        .await
        .unwrap();
    let (_, text_send) = team
        .alice
        .endpoint
        .outbox_batch(64)
        .await
        .unwrap()
        .into_iter()
        .find(|(outbox, _)| *outbox == text_id)
        .unwrap();
    let text: rtk_proto::SendAccepted = team
        .broker
        .sequence_raw(team.alice.device, text_send.clone())
        .await
        .open()
        .unwrap();
    let text_message = text.annotation.statement.message_ref();
    through(&team.bob, team.space, text_message.seq).await;
    team.alice
        .endpoint
        .process_delivery(rtk_proto::Deliver {
            annotation: text.annotation,
            header: text_send.header,
            mls: text_send.mls,
        })
        .await
        .unwrap();
    let id = team
        .alice
        .endpoint
        .accept_request(
            team.space,
            request,
            vec![AcceptanceEvidence::ArtifactHash([85; 32])],
        )
        .await
        .unwrap();
    let (_, send) = team
        .alice
        .endpoint
        .outbox_batch(64)
        .await
        .unwrap()
        .into_iter()
        .find(|(outbox, _)| *outbox == id)
        .unwrap();
    let accepted: rtk_proto::SendAccepted = team
        .broker
        .sequence_raw(team.alice.device, send.clone())
        .await
        .open()
        .unwrap();
    let seq = accepted.annotation.statement.seq;
    through(&team.bob, team.space, seq).await;
    team.clock.advance(DurationMs::from_secs(1));
    let key = rtk_crypto::KeyStore::signing_key(&*team.alice.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let mut facts = team.alice.facts.clone();
    facts.removals.push(rtk_sdk::DeviceRemoval {
        after_certificates: facts.chain.len(),
        removal: rtk_proto::Signed::sign(
            rtk_identity::DeviceSetRemoval {
                ground: None,
                principal: team.alice.principal,
                device: team.alice.device,
                removed_at: team.pki.now(),
            },
            &key,
        )
        .unwrap(),
        signer: key.verifying_key(),
        signed_after: None,
    });
    team.alice
        .endpoint
        .record_principal(facts.clone())
        .await
        .unwrap();
    team.carol.endpoint.record_principal(facts).await.unwrap();
    // A later device-set removal cannot invalidate the acceptance sequenced before it.
    team.alice
        .endpoint
        .process_delivery(rtk_proto::Deliver {
            annotation: accepted.annotation,
            header: send.header,
            mls: send.mls,
        })
        .await
        .unwrap();
    team.c = BrokerClient::start(team.carol.endpoint.clone(), team.broker.connector());
    team.c.connected(WAIT).await.unwrap();
    through(&team.carol, team.space, seq).await;
    for member in [&team.alice, &team.bob, &team.carol] {
        let snapshot = member
            .endpoint
            .request_snapshot(team.space, request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (snapshot.state, snapshot.accepted),
            (RequestState::Accepted, true)
        );
    }
    let history = team.carol.endpoint.history(team.space).await.unwrap();
    assert_eq!(
        history
            .iter()
            .find(|row| row.message == text_message)
            .unwrap()
            .status,
        rtk_sdk::HistoryStatus::Validated,
        "it was a member's device when it said so"
    );
    assert!(
        team.carol
            .endpoint
            .inbox_entry(text_message)
            .await
            .unwrap()
            .is_some()
    );
    team.b.close().await;
    team.c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn successful_dispatch_clears_previous_dispatch_failures() {
    let team = Team::new(7860).await;
    retry::set_retry_policy(&team.bob, rtk_delivery::RetryPolicy::webhook(4, 2).unwrap());
    let request = team.submit().await;
    let message = team
        .alice
        .endpoint
        .request_trace_message(request)
        .await
        .unwrap();
    EffectRunner::new(team.bob.endpoint.clone())
        .claim(&team.b, team.space, request, Generation(1))
        .await
        .unwrap();
    let (db, key, original) = retry_damaged_copy(&team, message).await;
    assert_eq!(
        team.bob
            .endpoint
            .next_dispatch()
            .await
            .unwrap()
            .unwrap()
            .message,
        message
    );
    team.bob
        .endpoint
        .report_handling(team.space, request, Generation(1), Some(Outcome::Failed))
        .await
        .unwrap();
    // An independent fault after a successful dispatch starts at one failure, rather than
    // accumulating with the repaired fault toward poison quarantine (PRD §10.1).
    db.execute(
        "UPDATE sdk_records SET value=?1 WHERE kind='copy' AND key=?2",
        rusqlite::params![vec![255u8], key],
    )
    .unwrap();
    team.clock.advance(DurationMs::from_secs(5));
    assert!(team.bob.endpoint.next_dispatch().await.unwrap().is_none());
    assert_eq!(
        team.bob
            .endpoint
            .inbox_entry(message)
            .await
            .unwrap()
            .unwrap()
            .state,
        rtk_sdk::InboxState::Pending
    );
    db.execute(
        "UPDATE sdk_records SET value=?1 WHERE kind='copy' AND key=?2",
        rusqlite::params![original, key],
    )
    .unwrap();
    team.clock.advance(DurationMs::from_secs(5));
    assert_eq!(
        team.bob
            .endpoint
            .next_dispatch()
            .await
            .unwrap()
            .unwrap()
            .message,
        message
    );
    drop(db);
    team.close().await;
}

/// Carol is away while Alice asks for something. When she comes back, her device reads the authority
/// feeds up to now before it reads what was sent meanwhile. The request counts all the same (§5.1,
/// §6.13).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_read_after_fresher_feeds_counts() {
    let mut team = Team::new(8015).await;
    team.c.close().await;
    let (seq, request) = ask(
        &team.pki,
        team.space,
        &team.alice,
        &team.alice,
        &team.a,
        team.carol.principal,
    )
    .await;
    team.clock.advance(DurationMs::from_mins(1));
    let carol = &team.carol.endpoint;
    carol.apply_feeds(team.pki.feeds(2)).await.unwrap();
    team.c = BrokerClient::start(carol.clone(), team.broker.connector());
    through(&team.carol, team.space, seq).await;
    let history = carol.history(team.space).await.unwrap();
    let row = history.iter().find(|row| row.message.seq == seq).unwrap();
    assert_eq!(row.status, rtk_sdk::HistoryStatus::Validated);
    let held = carol.request_snapshot(team.space, request).await.unwrap();
    assert!(held.is_some());
    team.close().await;
}

/// Carol is away while Alice asks for something and Bob does it, until nobody could run it any more
/// and its capability has run out. She holds the request and its result as the others do (§6.13), and
/// cannot run it (§5.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_away_past_a_deadline_holds_the_request_and_its_result() {
    let mut team = Team::new(8010).await;
    let thread = team.main_thread().await;
    team.c.close().await;
    let rights = [rtk_policy::Right::new("send").unwrap()].into();
    let key = team.alice.endpoint.device_key();
    let hour = DurationMs::from_hours(1);
    let capability = team
        .alice
        .endpoint
        .grant_capability(team.space, key, rights, hour);
    let (outbox, request) = team
        .alice
        .endpoint
        .request(RequestSpec {
            space: team.space,
            thread,
            op: "send".into(),
            args: Vec::new(),
            capability: capability.await.unwrap(),
            deadline: team.pki.now().saturating_add(hour),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    let asked = team.a.wait_accepted(outbox, WAIT).await.unwrap();
    through(&team.bob, team.space, asked).await;
    EffectRunner::new(team.bob.endpoint.clone())
        .claim(&team.b, team.space, request, Generation(1))
        .await
        .unwrap();
    let bob = &team.bob.endpoint;
    let done = bob.send_result(
        team.space,
        thread,
        request,
        ResultStatus::Completed,
        Vec::new(),
    );
    let seq = team.b.wait_accepted(done.await.unwrap(), WAIT).await;
    let seq = seq.unwrap();
    through(&team.alice, team.space, seq).await;
    team.clock.advance(DurationMs::from_hours(3));
    team.c = BrokerClient::start(team.carol.endpoint.clone(), team.broker.connector());
    through(&team.carol, team.space, seq).await;
    for member in [&team.alice, &team.bob, &team.carol] {
        let snapshot = member.endpoint.request_snapshot(team.space, request).await;
        let snapshot = snapshot.unwrap().expect("the request is held");
        assert_eq!(snapshot.state, RequestState::OperationallyClosed);
        let history = member.endpoint.history(team.space).await.unwrap();
        let result = history.iter().find(|row| row.message.seq == seq).unwrap();
        assert!(!matches!(result.status, rtk_sdk::HistoryStatus::Denied(_)));
    }
    let history = team.carol.endpoint.history(team.space).await.unwrap();
    let asked = history.iter().find(|row| row.message.seq == asked).unwrap();
    let carol = &team.carol.endpoint;
    let run = carol.authorize_tool(asked.message, "send".into(), Vec::new());
    assert!(run.await.is_err());
    team.close().await;
}

/// Answers every call, and knows nothing of it later.
struct Answers;
impl rtk_sdk::ExternalSystem for Answers {
    fn declaration(&self) -> rtk_sdk::ExternalDeclaration {
        rtk_sdk::ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: false,
        }
    }
    fn target(&self) -> &str {
        "https://answers.invalid/"
    }
    async fn call(&self, _: &rtk_sdk::EffectPermit, _: &str, _: &[u8]) -> rtk_sdk::CallResult {
        rtk_sdk::CallResult::Done(rtk_sdk::ExternalResponse {
            status: Some(200),
            body: b"for Alice".to_vec(),
        })
    }
    async fn lookup(&self, _: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        rtk_sdk::LookupAnswer::Unknown
    }
}

/// Alice asks Bob alone. What he says about it, what his call returned, the result and why she
/// disputes it go to the two of them, and to Carol, who has the keys of the space, only as headers
/// (§6.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_comes_of_a_request_goes_to_nobody_it_was_not_made_to() {
    let team = Team::new(8015).await;
    let thread = team.main_thread().await;
    let (alice, bob, carol) = (&team.alice, &team.bob, &team.carol.endpoint);
    let rights = [rtk_policy::Right::new(common::NOTIFY_E3).unwrap()].into();
    let key = alice.endpoint.device_key();
    let hour = DurationMs::from_hours(1);
    let capability = alice
        .endpoint
        .grant_capability(team.space, key, rights, hour);
    let asked = alice.endpoint.request(RequestSpec {
        space: team.space,
        thread,
        op: common::NOTIFY_E3.into(),
        args: Vec::new(),
        capability: capability.await.unwrap(),
        deadline: team.pki.now().saturating_add(hour),
        parent: None,
        audience: Audience::Principals([bob.principal].into()),
        wake: WakeLevel::None,
        wake_targets: Default::default(),
    });
    let (asked, request) = asked.await.unwrap();
    let asked = team.a.wait_accepted(asked, WAIT).await.unwrap();
    team.through(asked).await;
    let runner = EffectRunner::new(bob.endpoint.clone());
    let claimed = runner.claim(&team.b, team.space, request, Generation(1));
    claimed.await.unwrap();
    let said = bob
        .endpoint
        .progress_for_request(team.space, request, "half of it".into());
    let said = said.await.unwrap();
    team.through(team.b.wait_accepted(said, WAIT).await.unwrap())
        .await;
    let latest = bob.endpoint.sent_ref(said).await.unwrap();
    let reports: Vec<_> = team
        .broker
        .log(team.space)
        .await
        .into_iter()
        .filter(|delivery| delivery.header.statement.kind == rtk_types::Kind::Progress)
        .map(|delivery| {
            assert_eq!(
                delivery.header.statement.audience,
                Audience::Principals([alice.principal, bob.principal].into())
            );
            delivery.annotation.statement.message_ref()
        })
        .collect();
    assert_eq!(reports.len(), 2);
    assert!(
        alice
            .endpoint
            .inbox_entry(reports[0])
            .await
            .unwrap()
            .is_none()
    );
    assert!(alice.endpoint.inbox_entry(latest).await.unwrap().is_some());
    assert!(alice.endpoint.body(latest).await.is_ok());
    let ran = runner.run(&team.b, team.space, request, &Answers).await;
    ran.unwrap();
    let last = bob.endpoint.space_info(team.space).await.unwrap().cursor;
    team.through(last).await;
    let disputed =
        alice
            .endpoint
            .dispute_request(team.space, request, "not what I asked".into(), false);
    let disputed = team.a.wait_accepted(disputed.await.unwrap(), WAIT).await;
    let disputed = disputed.unwrap();
    team.through(disputed).await;

    let result = alice.endpoint.request_result(team.space, request).await;
    assert_eq!(result.unwrap(), Some(ResultStatus::Completed));
    let both = Audience::Principals([alice.principal, bob.principal].into());
    let theirs = carol.history(team.space).await.unwrap();
    let (mut progress, mut details, mut results, mut disputes) = (0, 0, 0, 0);
    for delivery in team.broker.log(team.space).await {
        let message = delivery.annotation.statement.message_ref();
        if message.seq <= asked {
            continue;
        }
        let Ok(body) = alice.endpoint.body(message).await else {
            continue;
        };
        match body.payload {
            rtk_proto::Payload::Progress(_) => progress += 1,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::OutcomeDetails { .. }) => {
                details += 1;
            }
            rtk_proto::Payload::Result(result) => {
                assert_eq!(result.output, b"for Alice");
                results += 1;
            }
            _ if message.seq == disputed => disputes += 1,
            _ => continue,
        }
        assert_eq!(delivery.header.statement.audience, both);
        let row = theirs.iter().find(|row| row.message == message).unwrap();
        assert_eq!(row.status, rtk_sdk::HistoryStatus::NotAddressed);
        assert!(carol.body(message).await.is_err());
    }
    for report in reports {
        assert_eq!(
            alice.endpoint.body(report).await.unwrap_err().outcome(),
            Outcome::TargetBurned
        );
        assert_eq!(
            theirs
                .iter()
                .find(|row| row.message == report)
                .unwrap()
                .status,
            rtk_sdk::HistoryStatus::NotAddressed
        );
        assert!(carol.body(report).await.is_err());
    }
    assert_eq!((progress, details, results, disputes), (0, 1, 1, 1));
    team.close().await;
}

/// Bob administers the space for ten minutes, says something, opens a thread and cancels Alice's
/// request. By the time Carol reads that his right has run out, and she knows already that his
/// device was removed. What he did counts at her as it does at Alice (§6.13).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_former_member_did_counts_for_who_reads_it_late() {
    let mut team = Team::new(8020).await;
    let request = team.submit().await;
    let role = rtk_sdk::RoleWrite {
        role: "steward".into(),
        expected: Generation(0),
        rights: [rtk_policy::Right::new("space:admin").unwrap()].into(),
        constraints: Default::default(),
        holders: [team.bob.principal].into(),
        parents: Vec::new(),
        expires: Some(team.pki.now().saturating_add(DurationMs::from_mins(10))),
        reason: "for the afternoon".into(),
        stop: Default::default(),
    };
    let alice = &team.alice.endpoint;
    let role = alice.write_role(team.space, role, rtk_sdk::RoleMutation::Create);
    let seq = team.a.wait_accepted(role.await.unwrap(), WAIT).await;
    team.through(seq.unwrap()).await;
    let thread = team.main_thread().await;
    team.c.close().await;

    let bob = &team.bob.endpoint;
    let said = bob.send_text(team.space, thread, "I did".into()).await;
    let said = said.unwrap();
    team.b.wait_accepted(said, WAIT).await.unwrap();
    let said = bob.sent_ref(said).await.unwrap();
    let opened = bob.create_thread(team.space, "leftovers".into()).await;
    let opened = opened.unwrap();
    let cancel = SafetyCommand::Cancel {
        request,
        cleanup: Vec::new(),
        reason: "not needed".into(),
    };
    let cancel = bob.safety_control(team.space, cancel).await.unwrap();
    let seq = team.b.wait_accepted(cancel, WAIT).await.unwrap();
    through(&team.alice, team.space, seq).await;

    team.clock.advance(DurationMs::from_mins(11));
    let key = rtk_crypto::KeyStore::signing_key(&*team.bob.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let mut facts = team.bob.facts.clone();
    facts.removals.push(rtk_sdk::DeviceRemoval {
        after_certificates: facts.chain.len(),
        removal: rtk_proto::Signed::sign(
            rtk_identity::DeviceSetRemoval {
                ground: None,
                principal: team.bob.principal,
                device: team.bob.device,
                removed_at: team.pki.now(),
            },
            &key,
        )
        .unwrap(),
        signer: key.verifying_key(),
        signed_after: None,
    });
    let carol = &team.carol.endpoint;
    carol.record_principal(facts).await.unwrap();
    team.c = BrokerClient::start(carol.clone(), team.broker.connector());
    through(&team.carol, team.space, seq).await;
    let state = async |member: &Member| {
        let snapshot = member.endpoint.request_snapshot(team.space, request).await;
        snapshot.unwrap().unwrap().state
    };
    assert_eq!(state(&team.carol).await, state(&team.alice).await);
    assert_eq!(state(&team.carol).await, RequestState::OperationallyClosed);
    assert!(carol.body(said).await.is_ok());
    let threads = carol.threads(team.space).await.unwrap();
    assert!(threads.iter().any(|(thread, _)| *thread == opened));
    team.close().await;
}

/// The first membership commit a client hears comes without its content.
struct Stripped<C> {
    inner: C,
    done: Arc<std::sync::atomic::AtomicBool>,
}
struct StrippedTransport<T> {
    inner: T,
    done: Arc<std::sync::atomic::AtomicBool>,
}
impl<C: rtk_sdk::Connector> rtk_sdk::Connector for Stripped<C> {
    type Transport = StrippedTransport<C::Transport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (inner, exporter) = self.inner.connect().await?;
        let done = self.done.clone();
        Ok((StrippedTransport { inner, done }, exporter))
    }
}
impl<T: rtk_proto::FrameTransport> rtk_proto::FrameTransport for StrippedTransport<T> {
    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }
    async fn send(&mut self, frame: rtk_proto::Frame) -> Result<(), rtk_proto::TransportError> {
        self.inner.send(frame).await
    }
    async fn recv(&mut self) -> Result<rtk_proto::Frame, rtk_proto::TransportError> {
        let frame = self.inner.recv().await?;
        if frame.is::<rtk_proto::Deliver>() {
            let mut item: rtk_proto::Deliver = frame.open().unwrap();
            let commit = item.header.statement.op_class == rtk_types::OpClass::Membership;
            if commit && !self.done.swap(true, std::sync::atomic::Ordering::SeqCst) {
                item.mls.clear();
                return Ok(rtk_proto::Frame::wrap(frame.corr, &item).unwrap());
            }
        }
        Ok(frame)
    }
}

/// Carol is connected all along. A commit that cannot be applied yet holds up more items than she
/// keeps. When it can, she reads those she dropped, on the connection she has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_wait_loses_nothing_that_came_behind_it() {
    let mut team = Team::new(8030).await;
    team.c.close().await;
    let connector = Stripped {
        inner: team.broker.connector(),
        done: Default::default(),
    };
    team.c = BrokerClient::start(team.carol.endpoint.clone(), connector);
    team.c.connected(WAIT).await.unwrap();
    let dave = Member::enroll(&team.pki, 8034, PrincipalKind::Human).await;
    for member in [&team.alice, &team.bob, &team.carol] {
        introduce(member, &dave).await;
    }
    let before = team.carol.endpoint.space_info(team.space).await.unwrap();
    // A newcomer holds the space's locator key once it is online.
    let d = BrokerClient::start(dave.endpoint.clone(), team.broker.connector());
    d.connected(WAIT).await.unwrap();
    join(&team.pki, &team.alice, &team.a, &dave, team.space).await;
    d.close().await;
    let thread = team.main_thread().await;
    let mut last = Seq(0);
    for n in 0..1_060 {
        let alice = &team.alice.endpoint;
        let id = alice.send_text(team.space, thread, format!("{n}")).await;
        last = team.a.wait_accepted(id.unwrap(), WAIT).await.unwrap();
    }
    let log = team.broker.log(team.space).await;
    let commit = log.into_iter().find(|item| {
        item.annotation.statement.seq > before.cursor
            && item.header.statement.op_class == rtk_types::OpClass::Membership
    });
    let commit = commit.unwrap();
    let held = team.carol.endpoint.space_info(team.space).await.unwrap();
    assert!(held.cursor < commit.annotation.statement.seq);
    team.carol.endpoint.process_delivery(commit).await.unwrap();
    through(&team.carol, team.space, last).await;
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_request_wakes_one_worker_and_the_other_can_take_over() {
    let team = Team::new(8180).await;
    owners_role(&team).await;
    let sender = &team.alice.endpoint;
    let space = team.space;
    let thread = sender.space_info(space).await.unwrap().main_thread;
    let mut workers = [(&team.bob, &team.b), (&team.carol, &team.c)];
    workers.sort_by_key(|(member, _)| member.principal);
    // The usual first worker has declared a quiet period covering the whole UTC day.
    let quiet = &workers[0].0.endpoint;
    quiet
        .set_quiet_hours(Some(rtk_types::QuietHours {
            from_minute: 0,
            until_minute: 1439,
            utc_offset_minutes: 0,
            ceiling: WakeLevel::None,
        }))
        .await
        .unwrap();
    quiet.declare_availability(true, true, None).await.unwrap();
    eventually(sender, || async {
        sender
            .member_availability(space)
            .await
            .unwrap()
            .iter()
            .any(|entry| {
                entry.principal == workers[0].0.principal && entry.declared.quiet_hours.is_some()
            })
    })
    .await;
    workers.reverse();
    let (id, request) = submit_to_owners(&team, None).await;
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let message = sender.sent_ref(id).await.unwrap();
    for (index, (worker, _)) in workers.iter().enumerate() {
        assert!(
            worker
                .endpoint
                .inbox_entry(message)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            worker
                .endpoint
                .next_dispatch()
                .await
                .unwrap()
                .map(|event| event.message),
            (index == 0).then_some(message)
        );
    }
    let [(first, a), (other, b)] = workers;
    EffectRunner::new(first.endpoint.clone())
        .claim(a, space, request, Generation(1))
        .await
        .unwrap();
    let release = first
        .endpoint
        .release_claim(space, thread, request, Generation(1))
        .await
        .unwrap();
    team.through(a.wait_accepted(release, WAIT).await.unwrap())
        .await;
    EffectRunner::new(other.endpoint.clone())
        .claim(b, space, request, Generation(2))
        .await
        .unwrap();
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_request_carries_the_exact_budget_to_the_sequencer() {
    let team = Team::new(8185).await;
    owners_role(&team).await;
    common::permit_spend(&team.alice, &team.a, team.space).await;
    let claim = rtk_proto::BudgetClaim {
        ledger: "tokens".into(),
        amount: 17,
    };
    let (id, request) = submit_to_owners(&team, Some(claim.clone())).await;
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let sent = team
        .broker
        .log(team.space)
        .await
        .into_iter()
        .find(|item| item.header.statement.request_id == request)
        .unwrap();
    let header = sent
        .header
        .verify(&team.alice.endpoint.device_key())
        .unwrap();
    assert_eq!(header.budget_claim, Some(claim));
    assert_eq!(header.wake_targets.len(), 1);
    assert_eq!(
        header.audience,
        Audience::Principals([team.bob.principal, team.carol.principal].into())
    );
    team.close().await;
}

async fn submit_to_owners(
    team: &Team,
    budget: Option<rtk_proto::BudgetClaim>,
) -> (rtk_sdk::OutboxId, RequestId) {
    let sender = &team.alice.endpoint;
    let space = team.space;
    let thread = sender.space_info(space).await.unwrap().main_thread;
    let capability = sender
        .grant_capability(
            space,
            sender.device_key(),
            [rtk_policy::Right::new("send").unwrap()].into(),
            DurationMs::from_hours(2),
        )
        .await
        .unwrap();
    sender
        .request_addressed_idempotent(
            RequestSpec {
                space,
                thread,
                op: "send".into(),
                args: Vec::new(),
                capability,
                deadline: team.pki.now().saturating_add(DurationMs::from_hours(2)),
                parent: None,
                audience: Audience::ThreadSubscribers,
                wake: WakeLevel::Normal,
                wake_targets: Default::default(),
            },
            None,
            RequestId::from_bytes([57; 16]),
            [58; 32],
            rtk_sdk::RequestTerms {
                budget,
                role: Some(rtk_api::dto::RoleAddress {
                    name: "owner".into(),
                    multicast: false,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap()
}

async fn owners_role(team: &Team) {
    let owners = [team.bob.principal, team.carol.principal];
    let role = team
        .alice
        .endpoint
        .write_role(
            team.space,
            rtk_sdk::RoleWrite {
                role: "owner".into(),
                expected: Generation(0),
                holders: owners.into(),
                rights: Default::default(),
                constraints: Default::default(),
                parents: vec![],
                expires: None,
                reason: "receive reports".into(),
                stop: Default::default(),
            },
            rtk_sdk::RoleMutation::Create,
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(role, WAIT).await.unwrap())
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_defect_reaches_both_owners_but_wakes_only_one() {
    let team = Team::new(8150).await;
    let owners = [team.bob.principal, team.carol.principal];
    owners_role(&team).await;
    let id = team
        .alice
        .endpoint
        .report_defect(
            team.space,
            None,
            rtk_proto::DefectReport {
                target: "build".into(),
                steps: vec!["run".into()],
                observed: "failed".into(),
                expected: "passed".into(),
                severity: rtk_proto::Severity::High,
                fingerprint: "build-failure".into(),
            },
            false,
            RequestId::from_bytes([41; 16]),
            [41; 32],
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let message = team.alice.endpoint.sent_ref(id).await.unwrap();
    let mut woken = Vec::new();
    for member in [&team.bob, &team.carol] {
        assert!(
            member
                .endpoint
                .inbox_entry(message)
                .await
                .unwrap()
                .is_some()
        );
        if let Some(event) = member.endpoint.next_dispatch().await.unwrap() {
            assert_eq!(event.message, message);
            woken.push(member.principal);
        }
    }
    assert_eq!(woken, [owners[0].min(owners[1])]);
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withdrawn_locator_stays_signed_but_cannot_be_opened_or_cited_again() {
    let mut team = Team::new(7976).await;
    let accepted = team.submit().await;
    team.complete(accepted).await;
    let pending = team.submit().await;
    team.complete(pending).await;
    let alice = &team.alice.endpoint;
    let other = alice
        .create_space(
            team.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = alice.space_info(other).await.unwrap().main_thread;
    let id = alice
        .send_text(other, thread, "evidence".into())
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let source = alice.sent_ref(id).await.unwrap();
    assert_ne!(source.space, team.space);
    let text = alice.create_locator(source).await.unwrap();
    let citation = AcceptanceEvidence::Locator(rtk_sdk::parse_locator(&text).unwrap());
    let id = alice
        .accept_result(team.space, accepted, vec![citation.clone()])
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let before = alice
        .acceptance_evidence(team.space, accepted)
        .await
        .unwrap()
        .unwrap();
    assert!(before.evidence[0].available);
    let lost = alice.burn_consequences(source).await.unwrap().evidence_lost;
    assert_eq!(
        lost,
        [format!(
            "evidence that {} accepted the result of request {}",
            team.alice.principal, accepted
        )]
    );

    // No transport can release either control until after withdrawal.
    team.a.close().await;
    let queued = alice
        .accept_request(team.space, pending, vec![citation.clone()])
        .await
        .unwrap();
    let rotation = alice.rotate_locator_key(team.space).await.unwrap();
    let withdrawal = rtk_policy::CapabilityWithdrawal {
        capability: "locator".parse().unwrap(),
        withdrawn_at: team.pki.now(),
        reason: "retired mechanism".into(),
    };
    let withdrawn = Outcome::CapabilityWithdrawn {
        id: withdrawal.capability.clone(),
    };
    alice
        .withdraw_capability(rtk_proto::Signed::sign(withdrawal, &team.pki.release).unwrap())
        .await
        .unwrap();
    assert!(matches!(alice.resolve_locator(text).await, Err(e) if e.outcome() == withdrawn));
    let after = alice
        .acceptance_evidence(team.space, accepted)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.statement, before.statement);
    assert!(!after.evidence[0].available);
    assert!(after.evidence[0].attestation.is_none());
    assert!(
        alice
            .burn_consequences(source)
            .await
            .unwrap()
            .evidence_lost
            .is_empty()
    );
    assert_eq!(
        alice
            .accept_result(team.space, pending, vec![citation.clone()])
            .await
            .unwrap_err()
            .outcome(),
        withdrawn
    );
    assert_eq!(
        alice
            .dispute_request_with_evidence(
                team.space,
                accepted,
                "review".into(),
                vec![citation],
                false
            )
            .await
            .unwrap_err()
            .outcome(),
        withdrawn
    );

    team.a = BrokerClient::start(alice.clone(), team.broker.connector());
    team.a.connected(WAIT).await.unwrap();
    for id in [queued, rotation] {
        assert_eq!(
            team.a.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
            withdrawn
        );
    }
    // A direct citation is independent of the withdrawn mechanism.
    let direct = alice
        .accept_result(
            team.space,
            pending,
            vec![AcceptanceEvidence::Message(source)],
        )
        .await
        .unwrap();
    team.a.wait_accepted(direct, WAIT).await.unwrap();
    assert!(
        alice
            .acceptance_evidence(team.space, pending)
            .await
            .unwrap()
            .unwrap()
            .evidence[0]
            .available
    );
    let lost = alice.burn_consequences(source).await.unwrap().evidence_lost;
    assert_eq!(
        lost,
        [format!(
            "evidence that {} accepted the result of request {}",
            team.alice.principal, pending
        )]
    );
    team.close().await;
}

async fn exhaust_handling(
    team: &Team,
    author: &Member,
    client: &BrokerClient,
) -> (RequestId, rtk_types::MessageRef) {
    const POISON_AFTER: u32 = 3;
    retry::set_retry_policy(
        &team.bob,
        rtk_delivery::RetryPolicy::webhook(4, POISON_AFTER).unwrap(),
    );
    let request = team.submit_as(author, client).await;
    let message = author
        .endpoint
        .request_trace_message(request)
        .await
        .unwrap();
    EffectRunner::new(team.bob.endpoint.clone())
        .claim(&team.b, team.space, request, Generation(1))
        .await
        .unwrap();
    // Each retry is of the same message while the sender's single-wake bucket is empty
    // (PRD §10.1, §11.5). The test explicitly supplies N and counts the failed attempts.
    for failed in 1..=POISON_AFTER {
        assert_eq!(
            team.bob
                .endpoint
                .next_dispatch()
                .await
                .unwrap()
                .unwrap()
                .message,
            message
        );
        let row = team
            .bob
            .endpoint
            .report_handling(team.space, request, Generation(1), Some(Outcome::Failed))
            .await
            .unwrap();
        assert_eq!(row.failed_attempts(), failed);
        assert_eq!(
            row.state(),
            if failed == POISON_AFTER {
                rtk_delivery::DeliveryState::Quarantined
            } else {
                rtk_delivery::DeliveryState::RetryPending
            }
        );
        team.clock.advance(DurationMs::from_secs(5 << (failed - 1)));
    }
    assert!(team.bob.endpoint.next_dispatch().await.unwrap().is_none());
    (request, message)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handling_retries_keep_a_borrowed_wake_but_a_distinct_request_needs_another_token() {
    let team = Team::new(9800).await;
    let alice = &team.alice.endpoint;
    let id = alice
        .publish_authority(
            team.space,
            team.carol.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(
                    ["read", "send", "claim", "request:root"]
                        .into_iter()
                        .map(|r| rtk_policy::Right::new(r).unwrap())
                        .collect(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let normal = rtk_policy::Right::new("wake:normal").unwrap();
    let role = rtk_sdk::RoleWrite {
        role: "one-wake".into(),
        expected: Generation(0),
        rights: [normal.clone()].into(),
        constraints: [rtk_policy::Constraint::WakeBudget(1)].into(),
        holders: [team.alice.principal].into(),
        parents: Vec::new(),
        expires: None,
        reason: "one wake per holder".into(),
        stop: Default::default(),
    };
    let id = alice
        .write_role(team.space, role, rtk_sdk::RoleMutation::Create)
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    alice
        .issue_grant(
            team.space,
            team.carol.principal,
            team.carol.endpoint.device_key(),
            [normal].into(),
            team.pki.now().saturating_add(DurationMs::from_mins(30)),
            None,
        )
        .await
        .unwrap();
    eventually(&team.carol.endpoint, || async {
        !team
            .carol
            .endpoint
            .grant_records(team.space)
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    exhaust_handling(&team, &team.carol, &team.c).await;
    let second = team.submit_as(&team.carol, &team.c).await;
    let message = team
        .carol
        .endpoint
        .request_trace_message(second)
        .await
        .unwrap();
    EffectRunner::new(team.bob.endpoint.clone())
        .claim(&team.b, team.space, second, Generation(1))
        .await
        .unwrap();
    // A damaged copy schedules a retry before this request has paid for any wake.
    drop(retry_damaged_copy(&team, message).await);
    assert!(team.bob.endpoint.next_dispatch().await.unwrap().is_none());
    assert_eq!(
        team.bob
            .endpoint
            .inbox_entry(message)
            .await
            .unwrap()
            .unwrap()
            .state,
        rtk_sdk::InboxState::InboxOnly
    );
    team.close().await;
}

async fn retry_damaged_copy(
    team: &Team,
    message: rtk_types::MessageRef,
) -> (rusqlite::Connection, Vec<u8>, Vec<u8>) {
    let key = [
        team.space.as_bytes().as_slice(),
        &message.seq.0.to_be_bytes(),
    ]
    .concat();
    let db = rusqlite::Connection::open(&team.bob.db).unwrap();
    let original: Vec<u8> = db
        .query_row(
            "SELECT value FROM sdk_records WHERE kind='copy' AND key=?1",
            [&key],
            |row| row.get(0),
        )
        .unwrap();
    db.execute(
        "UPDATE sdk_records SET value=?1 WHERE kind='copy' AND key=?2",
        rusqlite::params![vec![255u8], key],
    )
    .unwrap();
    assert!(team.bob.endpoint.next_dispatch().await.unwrap().is_none());
    db.execute(
        "UPDATE sdk_records SET value=?1 WHERE kind='copy' AND key=?2",
        rusqlite::params![original, key],
    )
    .unwrap();
    team.clock.advance(DurationMs::from_secs(5));
    (db, key, original)
}

/// Bob's process stops and starts again, with one wake per sender in five seconds.
async fn reopened(mut team: Team) -> Team {
    let limits = rtk_sdk::WakeLimits {
        per_sender: 1,
        per_recipient: 64,
        window: DurationMs::from_secs(5),
    };
    team.b.close().await;
    team.bob.reopen_with_wake(&team.pki, limits).await;
    team.b = BrokerClient::start(team.bob.endpoint.clone(), team.broker.connector());
    team.b.connected(WAIT).await.unwrap();
    team
}

/// Probe: whether the wake after a retry is dispatched, with one wake per sender in five seconds
/// throughout, and with or without a restart before the retry (PRD §10.1, §11.5).
async fn probe_wake_after_a_retry(seed: u64, restart: bool) -> bool {
    let team = Team::new(seed).await;
    let claimed = async |team: &Team| {
        let request = team.submit().await;
        let alice = &team.alice.endpoint;
        let message = alice.request_trace_message(request).await.unwrap();
        EffectRunner::new(team.bob.endpoint.clone())
            .claim(&team.b, team.space, request, Generation(1))
            .await
            .unwrap();
        (request, message)
    };
    let mut team = reopened(team).await;
    let (first, woken) = claimed(&team).await;
    let next = async |team: &Team| {
        let next = team.bob.endpoint.next_dispatch().await.unwrap();
        next.map(|dispatched| dispatched.message)
    };
    assert_eq!(next(&team).await, Some(woken));
    team.bob
        .endpoint
        .report_handling(team.space, first, Generation(1), Some(Outcome::Failed))
        .await
        .unwrap();
    if restart {
        team = reopened(team).await;
    }
    team.clock.advance(DurationMs::from_secs(6));
    assert_eq!(next(&team).await, Some(woken), "the retry");
    let (_, second) = claimed(&team).await;
    let dispatched = next(&team).await == Some(second);
    team.close().await;
    dispatched
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe_a_retry_without_a_restart_costs_no_wake() {
    assert!(probe_wake_after_a_retry(9_940, false).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe_a_retry_after_a_restart_costs_no_wake() {
    assert!(probe_wake_after_a_retry(9_950, true).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bystander_dispute_cannot_veto_acceptance() {
    let team = Team::new(7850).await;
    let request = team.submit().await;
    let space = team.space;
    let thread = team.main_thread().await;
    let mut input = rtk_sdk::Compose::new(
        space,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "evidence".into(),
            supersedes: None,
        }),
    );
    input.request = Some(rtk_sdk::RequestHeader {
        request_id: request,
        parent: None,
        op_class: rtk_types::OpClass::Inform,
        effect_class: None,
        capability: None,
        effect_key: None,
    });
    input.retention =
        rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(90)));
    input.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::OnDisputeClose]),
        hide_until_floor: false,
    });
    let id = team.alice.endpoint.send(input).await.unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    let evidence = team.alice.endpoint.sent_ref(id).await.unwrap();
    team.complete(request).await;
    let mut control = rtk_sdk::Compose::new(
        space,
        thread,
        rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: "rtk-sdk.request-lifecycle".into(),
            body: rtk_codec::to_vec(&ForgedLifecycle::DisputeEvidence {
                request,
                reason: "objection".into(),
                evidence: vec![],
                resolve: false,
            })
            .unwrap(),
        }),
    );
    control.request = Some(rtk_sdk::RequestHeader {
        request_id: request,
        parent: None,
        op_class: rtk_types::OpClass::Control,
        effect_class: None,
        capability: None,
        effect_key: None,
    });
    control.state_change = Some((rtk_proto::StateChange::Dispute, Generation(0)));
    let id = team.carol.endpoint.send(control).await.unwrap();
    // The control is sequenced, but its sealed statement is refused even
    // by the sender. Wait for both readers to see the signed objection.
    assert_eq!(
        team.c.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let log = team.broker.log(space).await;
    let dispute = log
        .iter()
        .find(|row| {
            row.header.statement.claimed_state_change == Some(rtk_proto::StateChange::Dispute)
        })
        .unwrap();
    team.through(dispute.annotation.statement.seq).await;
    let resolvers = async || {
        team.bob
            .endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap()
            .dispute_resolvers
    };
    assert_eq!(resolvers().await, [team.alice.principal].into());
    let id = team
        .alice
        .endpoint
        .accept_request(
            space,
            request,
            vec![AcceptanceEvidence::ArtifactHash([83; 32])],
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    for member in [&team.alice, &team.bob] {
        assert!(
            member
                .endpoint
                .request_snapshot(space, request)
                .await
                .unwrap()
                .unwrap()
                .accepted
        );
    }
    team.clock.advance(rtk_delivery::DISPUTE_WINDOW);
    for member in [&team.alice, &team.bob] {
        member.endpoint.settle_due_burns().await.unwrap();
        assert_eq!(
            member.endpoint.erasure(evidence).await.unwrap(),
            rtk_sdk::Erasure::Held
        );
    }
    let id = team
        .alice
        .endpoint
        .dispute_request(space, request, "settled".into(), true)
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    assert!(resolvers().await.is_empty());
    for member in [&team.alice, &team.bob] {
        assert_ne!(
            member.endpoint.erasure(evidence).await.unwrap(),
            rtk_sdk::Erasure::Held
        );
    }
    team.close().await;
}

#[derive(Clone, Copy)]
enum ForkCase {
    Ceiling,
    Compacted,
    Waiting,
}

async fn delete_forks(case: ForkCase) {
    use rtk_sdk::space_management::{PolicyChange, RetentionOptions};
    let team = Team::new(7860).await;
    let endpoint = &team.alice.endpoint;
    let input = fork_input(&team).await;
    let id = endpoint.send(input).await.unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let original = endpoint.sent_ref(id).await.unwrap();
    let count = match case {
        ForkCase::Waiting => 9,
        ForkCase::Ceiling => 2,
        ForkCase::Compacted => 1,
    };
    for i in 0..count {
        let floor = if i == 0 && matches!(case, ForkCase::Ceiling) {
            300
        } else {
            0
        };
        let space = fork_copy(&team, original, floor).await;
        eventually(endpoint, || async {
            endpoint
                .projection_inventory(original.space, None, 10)
                .await
                .unwrap()
                .iter()
                .any(|c| c.message.space == space)
        })
        .await;
    }
    let mut copies = endpoint
        .projection_inventory(original.space, None, 10)
        .await
        .unwrap();
    copies.sort_by_key(|c| c.message.space);
    let mut expected = None;
    for (i, copy) in copies.iter().enumerate() {
        let space = copy.message.space;
        let policy = endpoint.managed_policy(space).await.unwrap();
        let change = match case {
            ForkCase::Compacted => PolicyChange {
                retention_options: Some(RetentionOptions {
                    allowed_triggers: Default::default(),
                    compact_tombstones: true,
                    force_mls_update: false,
                    reporting: true,
                }),
                ..Default::default()
            },
            ForkCase::Ceiling if policy.retention_floor != DurationMs::ZERO => PolicyChange {
                retention: rtk_types::RetentionClass::new(
                    DurationMs::ZERO,
                    Some(DurationMs::from_secs(240)),
                ),
                ..Default::default()
            },
            ForkCase::Waiting if i < 8 => PolicyChange {
                retention: rtk_types::RetentionClass::new(
                    DurationMs::from_secs(300),
                    Some(DurationMs::from_days(30)),
                ),
                ..Default::default()
            },
            _ => {
                expected = Some(copy.message);
                continue;
            }
        };
        let (id, _) = endpoint
            .change_space_policy(space, policy.generation, change)
            .await
            .unwrap();
        team.a.wait_accepted(id, WAIT).await.unwrap();
    }
    if matches!(case, ForkCase::Compacted) {
        let copy = copies[0].message;
        let feed = team
            .pki
            .global_burn(&team.broker, &team.alice, copy, 2)
            .await;
        endpoint.apply_feeds(feed).await.unwrap();
        assert_eq!(endpoint.compact_tombstones().await.unwrap(), 1);
        assert!(endpoint.history_entry(copy).await.unwrap().is_none());
    }
    let requested = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = requested.clone();
    team.broker.answer(
        rtk_broker::wire::ops::BURN,
        Box::new(move |_, _, frame| {
            let burn = frame.open::<rtk_broker::wire::BurnSubmit>().unwrap();
            seen.lock().unwrap().push(burn.request);
            // Deliver the signed confirmation through the feed below.
            Err(Outcome::TimedOut)
        }),
    );
    let feed = team
        .pki
        .global_burn(&team.broker, &team.alice, original, 3)
        .await;
    endpoint.apply_feeds(feed).await.unwrap();
    team.a.burn_copies().await.unwrap();
    let requests = std::mem::take(&mut *requested.lock().unwrap());
    assert_eq!(requests.len(), usize::from(expected.is_some()));
    if let Some(copy) = expected {
        let feed = team
            .pki
            .global_burn(&team.broker, &team.alice, copy, 4)
            .await;
        assert_eq!(
            feed.statement.tombstones[0].statement.burn_authorization,
            rtk_proto::BurnAuthorization::Explicit(requests[0].clone())
        );
        endpoint.apply_feeds(feed).await.unwrap();
        assert!(!endpoint.message_tombstones(copy).await.unwrap().is_empty());
    }
    team.close().await;
}

#[tokio::test]
async fn fork_burn_survives_a_conflicting_ceiling() {
    delete_forks(ForkCase::Ceiling).await;
}
#[tokio::test]
async fn fork_burn_skips_a_compacted_copy() {
    delete_forks(ForkCase::Compacted).await;
}
#[tokio::test]
async fn fork_burn_skips_eight_waiting_copies() {
    delete_forks(ForkCase::Waiting).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spending_on_own_request_requires_current_right_and_class_even_at_provider_start() {
    let team = Team::new(8174).await;
    let endpoint = &team.alice.endpoint;
    let space = team.space;
    let ledger = BudgetId([45; 16]);
    let first = team.submit().await;
    let second = team.submit().await;
    for command in [
        Budget::Create {
            ledger,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 100,
            concurrency: 2,
        },
        Budget::Prices {
            ledger,
            prices: rtk_delivery::PriceTable {
                version: Generation(1),
                input_price: 2,
                output_price: 3,
            },
        },
    ] {
        endpoint.monetary_budget(command).await.unwrap();
    }
    let reserve = |request| Budget::Reserve {
        ledger,
        space,
        request,
        input: rtk_delivery::CostInput {
            max_input: Some(3),
            max_output: Some(4),
            provider_output_cap: true,
            tool_cost: Some(0),
        },
    };
    let Budget::Reserve { input, .. } = reserve(first) else {
        unreachable!()
    };
    let preview = async || {
        endpoint
            .preview_reservation(ledger, space, first, input, None)
            .await
            .unwrap()
            .1
    };
    assert_eq!(preview().await, Err(Outcome::PolicyDenied));
    assert_eq!(
        endpoint
            .monetary_budget(reserve(first))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    common::permit_spend(&team.alice, &team.a, space).await;
    assert_eq!(preview().await, Ok(Some(18)));
    assert_eq!(
        endpoint
            .monetary_budget_view(ledger)
            .await
            .unwrap()
            .reserved,
        0
    );
    assert_eq!(
        endpoint
            .monetary_budget(reserve(first))
            .await
            .unwrap()
            .reserved,
        18
    );
    let mut rules = endpoint
        .authority_view(space, team.alice.principal)
        .await
        .unwrap()
        .rules;
    rules.minimums.require(
        rtk_policy::Right::new("spend").unwrap(),
        rtk_types::EnforcementClass::X1,
    );
    let change = endpoint
        .publish_authority(space, team.alice.principal, rules)
        .await
        .unwrap();
    team.through(team.a.wait_accepted(change, WAIT).await.unwrap())
        .await;
    assert_eq!(
        endpoint
            .monetary_budget(reserve(second))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        endpoint
            .begin_provider_usage(ledger, first)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let view = endpoint
        .monetary_budget(Budget::Cancel {
            ledger,
            request: first,
        })
        .await
        .unwrap();
    assert_eq!((view.headroom, view.reserved, view.disputed), (100, 0, 0));
    let qualified = team
        .pki
        .posture(endpoint, 2, rtk_types::EnforcementClass::X1)
        .await;
    endpoint.record_posture(qualified).await.unwrap();
    assert_eq!(
        endpoint
            .monetary_budget(reserve(second))
            .await
            .unwrap()
            .reserved,
        18
    );
    endpoint.begin_provider_usage(ledger, second).await.unwrap();
    let third = team.submit().await;
    endpoint.monetary_budget(reserve(third)).await.unwrap();
    let narrowed = endpoint
        .add_request_constraints(
            space,
            third,
            [rtk_policy::Constraint::NoExternalEffects].into(),
        )
        .await
        .unwrap();
    team.through(team.a.wait_accepted(narrowed, WAIT).await.unwrap())
        .await;
    assert_eq!(
        endpoint
            .begin_provider_usage(ledger, third)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acceptance_does_not_require_every_member_to_hold_the_cited_space() {
    let (team, request) = completed_with_contract(7937).await;
    let alice = &team.alice.endpoint;
    let space = alice
        .create_space(
            team.pki.template(rtk_policy::SpaceTemplate::Solo),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = alice.space_info(space).await.unwrap().main_thread;
    let id = alice
        .send_text(space, thread, "signed test results".into())
        .await
        .unwrap();
    team.a.wait_accepted(id, WAIT).await.unwrap();
    let citation = AcceptanceEvidence::Message(alice.sent_ref(id).await.unwrap());
    let id = alice
        .accept_request(team.space, request, vec![citation])
        .await
        .unwrap();
    team.through(team.a.wait_accepted(id, WAIT).await.unwrap())
        .await;
    for member in [&team.alice, &team.bob, &team.carol] {
        assert!(
            member
                .endpoint
                .request_snapshot(team.space, request)
                .await
                .unwrap()
                .unwrap()
                .accepted
        );
    }
    team.close().await;
}
