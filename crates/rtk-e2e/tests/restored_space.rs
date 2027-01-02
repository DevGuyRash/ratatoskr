//! PRD §8.5, §19 steps 3 and 5. The shipped broker goes on from an older backup beside its complete
//! journals, and real devices of the members meet it again.
#![cfg(target_os = "linux")]
#[path = "../../rtkd-core/tests/support/ops_l_api.rs"]
mod api;
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/broker_pki.rs"]
mod pki;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;

use common::{Backend, Env, Start, Stores, WAIT};
use rtk_proto::{HeaderBurnClass, PrincipalKind};
use rtk_sdk::space_management::{PolicyChange, RetentionOptions, TriggerKind};
use rtk_sdk::{BrokerClient, Compose, Erasure, OutboxId, OutboxStatus, SpaceKind};
use rtk_types::{BurnClass, BurnTrigger, DurationMs, MessageRef, RequestId, SpaceId};

/// Two members of one space, whose devices outlive every broker they meet.
struct World {
    env: Env,
    pki: sdk::Pki,
    options: Start,
    owner: sdk::Member,
    guest: sdk::Member,
    space: SpaceId,
    /// Only the owner's.
    other: SpaceId,
}

impl World {
    async fn new(backend: Backend) -> Option<(Self, common::TestBroker, [BrokerClient; 2])> {
        Self::with_clock(backend, None).await
    }

    async fn with_clock(
        backend: Backend,
        clock: Option<std::sync::Arc<rtk_env::ManualClock>>,
    ) -> Option<(Self, common::TestBroker, [BrokerClient; 2])> {
        let env = Env::new(backend).await?;
        let (mut pki, anchor) = pki::broker_pki(&env);
        if let Some(clock) = &clock {
            pki.clock = clock.clone();
        }
        let owner = sdk::Member::enroll(&pki, 7921, PrincipalKind::Human).await;
        let guest = sdk::Member::enroll(&pki, 7922, PrincipalKind::Human).await;
        let options = Start {
            clock,
            trust: Some(vec![env.org.anchor.clone(), anchor]),
            ..Default::default()
        };
        let broker = env.start(options.clone()).await;
        let options = Start {
            listen: Some(broker.addr),
            ..options
        };
        for member in [&owner, &guest] {
            let identity = member.endpoint.identity().await.unwrap();
            let entry = rtk_kt::KtEntry {
                principal: member.principal,
                devices: vec![identity.certificate.statement],
                custodian_keys: vec![],
                controller_set: identity.credential.statement.controller_set.clone(),
                credentials: vec![identity.credential.statement],
                attributes: vec![],
            };
            let of = rtk_kt::LookupIdentifier::Principal(member.principal);
            broker.running.kt_append(of, entry).await;
        }
        sdk::introduce(&owner, &guest).await;
        for member in [&owner, &guest] {
            member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
        }
        let mut world = Self {
            env,
            pki,
            options,
            owner,
            guest,
            space: SpaceId::from_bytes([0; 16]),
            other: SpaceId::from_bytes([0; 16]),
        };
        let author = world.connects(&world.owner).await;
        let reader = world.connects(&world.guest).await;
        let team = world.pki.template(rtk_policy::SpaceTemplate::Team);
        let solo = world.pki.template(rtk_policy::SpaceTemplate::Solo);
        let endpoint = &world.owner.endpoint;
        let space = endpoint.create_space(team, SpaceKind::Group).await.unwrap();
        endpoint.publish_space(&author, space).await.unwrap();
        let other = endpoint.create_space(solo, SpaceKind::Solo).await.unwrap();
        endpoint.publish_space(&author, other).await.unwrap();
        author.flush();
        reader.flush();
        sdk::join(&world.pki, &world.owner, &author, &world.guest, space).await;
        for member in [&world.owner, &world.guest] {
            member
                .endpoint
                .acknowledge_membership(space, None)
                .await
                .unwrap();
        }
        (world.space, world.other) = (space, other);
        let first = world.says(&world.owner, other, "alone").await;
        author.wait_accepted(first, WAIT).await.unwrap();
        Some((world, broker, [author, reader]))
    }

    async fn connects(&self, member: &sdk::Member) -> BrokerClient {
        let address = self.options.listen.unwrap();
        let network =
            sdk::loopback_network(&self.env.ca, self.pki.clock.clone(), &[address.port()]);
        let client = BrokerClient::start_bootstrap(
            member.endpoint.clone(),
            pki::connector(network, address),
        );
        client.connected(WAIT).await.unwrap();
        client
    }

    /// `member` comes back to a broker: the deletions first, then the messages, as the daemon does.
    async fn returns(&self, member: &sdk::Member) -> BrokerClient {
        let client = self.connects(member).await;
        client.synchronize_burns().await.unwrap();
        client.flush();
        client
    }

    async fn runs(&self, stores: &Stores) -> common::TestBroker {
        let options = self.options.clone();
        let broker = self.env.start_with(stores, self.env.seed, options, None);
        let broker = broker.await;
        assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
        broker
    }

    async fn says(&self, member: &sdk::Member, space: SpaceId, text: &str) -> OutboxId {
        let endpoint = &member.endpoint;
        let thread = endpoint.space_info(space).await.unwrap().main_thread;
        endpoint
            .send_text(space, thread, text.into())
            .await
            .unwrap()
    }

    /// The owner says `text` in the shared space, and the broker takes it.
    async fn owner_said(&self, author: &BrokerClient, text: &str) -> MessageRef {
        let id = self.says(&self.owner, self.space, text).await;
        author.wait_accepted(id, WAIT).await.unwrap();
        self.owner.endpoint.sent_ref(id).await.unwrap()
    }

    /// The owner sends a message that `trigger` burns, and the guest reads it.
    async fn owner_said_until(&self, author: &BrokerClient, trigger: BurnTrigger) -> MessageRef {
        let endpoint = &self.owner.endpoint;
        let thread = endpoint.space_info(self.space).await.unwrap().main_thread;
        let text = rtk_proto::TextPayload {
            text: "burns by its trigger".into(),
            supersedes: None,
        };
        let mut compose = Compose::new(self.space, thread, rtk_proto::Payload::Text(text));
        compose.burn = Some(burns_on(trigger));
        compose.retention = Some(a_month());
        let id = endpoint.send(compose).await.unwrap();
        author.wait_accepted(id, WAIT).await.unwrap();
        let sent = endpoint.sent_ref(id).await.unwrap();
        holds(&self.guest, sent).await;
        sent
    }

    /// The owner asks for work in a space whose requests burn on `trigger`, and the guest reads it.
    async fn owner_asked_until(
        &self,
        author: &BrokerClient,
        trigger: BurnTrigger,
    ) -> (MessageRef, RequestId) {
        let (endpoint, space) = (&self.owner.endpoint, self.space);
        let change = PolicyChange {
            retention_options: Some(RetentionOptions {
                allowed_triggers: [TriggerKind::OnOperationalClose, TriggerKind::OnDisputeClose]
                    .into(),
                compact_tombstones: false,
                force_mls_update: true,
                reporting: false,
            }),
            retention: Some(a_month()),
            default_burn: Some(burns_on(trigger)),
            ..Default::default()
        };
        self.owner_changes(author, change).await;
        let capability = endpoint
            .grant_capability(
                space,
                endpoint.device_key(),
                [rtk_policy::Right::new("send").unwrap()].into(),
                DurationMs::from_hours(2),
            )
            .await
            .unwrap();
        let (id, request) = endpoint
            .request(rtk_sdk::RequestSpec {
                space,
                thread: endpoint.space_info(space).await.unwrap().main_thread,
                op: "send".into(),
                args: Vec::new(),
                capability,
                deadline: self.pki.now().saturating_add(DurationMs::from_hours(2)),
                parent: None,
                audience: rtk_proto::Audience::ThreadSubscribers,
                wake: rtk_types::WakeLevel::Normal,
                wake_targets: [self.guest.principal].into(),
            })
            .await
            .unwrap();
        author.wait_accepted(id, WAIT).await.unwrap();
        let sent = endpoint.sent_ref(id).await.unwrap();
        holds(&self.guest, sent).await;
        (sent, request)
    }

    /// The owner changes the policy of the shared space.
    async fn owner_changes(&self, author: &BrokerClient, change: PolicyChange) {
        let endpoint = &self.owner.endpoint;
        let policy = endpoint.managed_policy(self.space).await.unwrap();
        let changed = endpoint.change_space_policy(self.space, policy.generation, change);
        let (id, _) = changed.await.unwrap();
        author.wait_accepted(id, WAIT).await.unwrap();
    }

    /// The owner deletes `message` for everybody.
    async fn owner_deletes(&self, author: &BrokerClient, message: MessageRef) {
        let request = self.owner.endpoint.request_burn(message).await.unwrap();
        author.burn(request).await.unwrap();
        erased(&self.owner, message).await;
    }

    /// Everything that `member` was told is wrong with the shared space.
    async fn trouble(&self, member: &sdk::Member) -> rtk_sdk::Trouble {
        member.endpoint.trouble(self.space).await.unwrap()
    }
}

/// Some triggers need an end that comes in any case.
fn a_month() -> rtk_types::RetentionClass {
    rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(30))).unwrap()
}

fn burns_on(trigger: BurnTrigger) -> HeaderBurnClass {
    HeaderBurnClass {
        triggers: BurnClass::new([trigger]),
        hide_until_floor: false,
    }
}

/// The copy of `member` is erased, on a proof that they checked.
async fn erased(member: &sdk::Member, message: MessageRef) {
    let endpoint = &member.endpoint;
    sdk::eventually(endpoint, || async {
        endpoint.erasure(message).await.unwrap() != Erasure::Held
            && !endpoint
                .message_tombstones(message)
                .await
                .unwrap_or_default()
                .is_empty()
    })
    .await;
    assert!(endpoint.body(message).await.is_err());
}

async fn holds(member: &sdk::Member, message: MessageRef) {
    let endpoint = &member.endpoint;
    sdk::eventually(endpoint, || async { endpoint.body(message).await.is_ok() }).await;
}

async fn gone(member: &sdk::Member, message: MessageRef) {
    let endpoint = &member.endpoint;
    sdk::eventually(endpoint, || async { endpoint.body(message).await.is_err() }).await;
}

/// The broker lost an ordinary message, and closes the space. It still has every deletion, so a
/// member who was away loses the copy they hold. Nobody meets a contradiction, nothing new goes
/// into the space, everything else goes on, and a newer backup opens the space again.
async fn a_closed_space_deletes(backend: Backend) {
    let Some((world, broker, [author, reader])) = World::new(backend).await else {
        return;
    };
    let (space, owner, guest) = (world.space, &world.owner, &world.guest);
    let deleted = world.owner_said(&author, "deleted for everybody").await;
    let kept = world.owner_said(&author, "stays").await;
    holds(guest, deleted).await;
    holds(guest, kept).await;
    reader.close().await;
    author.close().await;
    broker.stop().await;
    let older = common::older_primary(&world.env).await;

    let complete = Stores::main(&world.env);
    let broker = world.runs(&complete).await;
    let author = world.returns(owner).await;
    let lost = world.owner_said(&author, "after the backup").await;
    world.owner_deletes(&author, deleted).await;
    author.close().await;
    broker.stop().await;

    let broker = world.runs(&older).await;
    let closed = broker.report.closed_spaces.clone();
    assert!(
        matches!(closed[..], [(of, from)] if of == space && from <= lost.seq),
        "{closed:?}"
    );
    // The member who was away never saw what was lost, and has the broker's word alone.
    let reader = world.returns(guest).await;
    erased(guest, deleted).await;
    assert!(guest.endpoint.body(kept).await.is_ok());
    sdk::eventually(&guest.endpoint, || async {
        !world.trouble(guest).await.regressions.is_empty()
    })
    .await;
    let told = world.trouble(guest).await;
    assert!(told.contradiction.is_none(), "{told:?}");
    assert!(told.regressions[0].0.only_told(), "{told:?}");
    let waiting = world.says(guest, space, "waits").await;
    reader.flush();
    // The one who wrote it has more than the broker.
    let author = world.returns(owner).await;
    // They have the broker's word first, and find what is missing when they read the log.
    sdk::eventually(&owner.endpoint, || async {
        let known = world.trouble(owner).await.regressions;
        known.iter().any(|(loss, _)| !loss.only_told())
    })
    .await;
    let missed = world.trouble(owner).await;
    assert!(missed.contradiction.is_none(), "{missed:?}");
    let loss = &missed.regressions[0].0;
    assert!(
        loss.held >= lost.seq.0 && loss.broker < loss.held,
        "{loss:?}"
    );
    let elsewhere = world.says(owner, world.other, "goes on").await;
    author.wait_accepted(elsewhere, WAIT).await.unwrap();
    assert_eq!(
        guest.endpoint.outbox_status(waiting).await.unwrap(),
        OutboxStatus::Queued
    );
    reader.close().await;
    author.close().await;
    broker.stop().await;

    // The operator finds the newer copy.
    let broker = world.runs(&complete).await;
    assert_eq!(broker.report.closed_spaces, []);
    let reader = world.returns(guest).await;
    reader.wait_accepted(waiting, WAIT).await.unwrap();
    holds(guest, lost).await;
    let told = world.trouble(guest).await;
    assert!(
        told.regressions.is_empty() && told.contradiction.is_none(),
        "{told:?}"
    );
    assert!(guest.endpoint.body(deleted).await.is_err());
    reader.close().await;
    broker.stop().await;
}

/// A message sent after the backup and deleted again: the journal accounts for every position, that
/// of the key change which follows a deletion included. The
/// device that has the notice of the deletion meets the same one again, the one that was away has
/// nothing to report, and the conversation goes on.
async fn a_deletion_accounts_for_the_loss(backend: Backend) {
    let Some((world, broker, [author, reader])) = World::new(backend).await else {
        return;
    };
    let (owner, guest) = (&world.owner, &world.guest);
    let kept = world.owner_said(&author, "stays").await;
    holds(guest, kept).await;
    reader.close().await;
    author.close().await;
    broker.stop().await;
    let older = common::older_primary(&world.env).await;

    let broker = world.runs(&Stores::main(&world.env)).await;
    let author = world.returns(owner).await;
    let deleted = world.owner_said(&author, "sent and deleted").await;
    let epoch = owner.endpoint.space_info(world.space).await.unwrap().epoch;
    world.owner_deletes(&author, deleted).await;
    // The device has the notice too, which stands behind the message, and changed the keys.
    sdk::eventually(&owner.endpoint, || async {
        let now = owner.endpoint.space_info(world.space).await.unwrap();
        now.cursor > deleted.seq && now.epoch > epoch
    })
    .await;
    author.close().await;
    broker.stop().await;

    let broker = world.runs(&older).await;
    assert_eq!(broker.report.closed_spaces, []);
    let author = world.returns(owner).await;
    let reader = world.returns(guest).await;
    let after = world.owner_said(&author, "after the loss").await;
    holds(guest, after).await;
    let answer = world.says(guest, world.space, "still here").await;
    reader.wait_accepted(answer, WAIT).await.unwrap();
    holds(owner, guest.endpoint.sent_ref(answer).await.unwrap()).await;
    for member in [owner, guest] {
        let trouble = world.trouble(member).await;
        assert!(
            trouble.contradiction.is_none() && trouble.regressions.is_empty(),
            "{trouble:?}"
        );
    }
    assert!(guest.endpoint.body(deleted).await.is_err());
    author.close().await;
    reader.close().await;
    broker.stop().await;
}

/// What a message burns with, apart from a request to delete it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Until {
    Time,
    Acknowledged,
    /// The owner read the deletion and signed length, but no receipts.
    Parked,
    SpaceClose,
    OperationalClose,
    DisputeClose,
}

/// The trigger of a message fires after the backup, in the part of the log that is lost. Whoever was
/// away gets the deletion and can no longer read the message. The journal has the receipts and the
/// close statement, so those copies are erased. It does not have the state changes of a request:
/// such a copy is hidden, and erased once the log is back.
async fn a_closed_space_deletes_what_its_trigger_ended(backend: Backend, until: Until) {
    let Some((world, broker, [author, reader])) = World::new(backend).await else {
        return;
    };
    let (space, owner, guest) = (world.space, &world.owner, &world.guest);
    let kept = world.owner_said(&author, "stays").await;
    holds(guest, kept).await;
    let (message, request) = match until {
        Until::Time => {
            let after = DurationMs::from_secs(15);
            let trigger = BurnTrigger::AfterDuration { after };
            (world.owner_said_until(&author, trigger).await, None)
        }
        Until::Acknowledged | Until::Parked => {
            let trigger = BurnTrigger::AfterAck;
            (world.owner_said_until(&author, trigger).await, None)
        }
        Until::SpaceClose => {
            let trigger = BurnTrigger::OnSpaceClose;
            (world.owner_said_until(&author, trigger).await, None)
        }
        Until::OperationalClose | Until::DisputeClose => {
            let trigger = if until == Until::DisputeClose {
                BurnTrigger::OnDisputeClose
            } else {
                BurnTrigger::OnOperationalClose
            };
            let (message, request) = world.owner_asked_until(&author, trigger).await;
            (message, Some(request))
        }
    };
    reader.close().await;
    author.close().await;
    broker.stop().await;
    let older = common::older_primary(&world.env).await;

    let complete = Stores::main(&world.env);
    let broker = world.runs(&complete).await;
    // The recipient acknowledges. Everything else is the author's.
    let (there, away) = if matches!(until, Until::Acknowledged | Until::Parked) {
        (guest, owner)
    } else {
        (owner, guest)
    };
    let client = world.returns(there).await;
    let lost = world.says(there, space, "after the backup").await;
    client.wait_accepted(lost, WAIT).await.unwrap();
    let endpoint = &there.endpoint;
    match (until, request) {
        (Until::Time, _) => {}
        (Until::Acknowledged | Until::Parked, _) => endpoint.acknowledge(message).await.unwrap(),
        (Until::SpaceClose, _) => {
            let id = endpoint.close_space(space).await.unwrap();
            client.wait_accepted(id, WAIT).await.unwrap();
        }
        (_, Some(request)) => {
            let cancel = rtk_delivery::SafetyCommand::Cancel {
                request,
                cleanup: vec![],
                reason: "not needed any more".into(),
            };
            let id = endpoint.safety_control(space, cancel).await.unwrap();
            client.wait_accepted(id, WAIT).await.unwrap();
            for resolve in [false, true] {
                if until == Until::DisputeClose {
                    let reason = "look at it".into();
                    let disputed = endpoint.dispute_request(space, request, reason, resolve);
                    let id = disputed.await.unwrap();
                    client.wait_accepted(id, WAIT).await.unwrap();
                }
            }
        }
        _ => unreachable!(),
    }
    client.flush();
    erased(there, message).await;
    client.close().await;
    if until == Until::Parked {
        // Learn of the deletion without reading the receipts in the space log.
        let waiting = world.connects(away).await;
        waiting.synchronize_burns().await.unwrap();
        assert_eq!(away.endpoint.erasure(message).await.unwrap(), Erasure::Held);
        assert!(away.endpoint.body(message).await.is_err());
        waiting.close().await;
    }
    broker.stop().await;

    let broker = world.runs(&older).await;
    let closed = broker.report.closed_spaces.clone();
    assert!(matches!(closed[..], [(of, _)] if of == space), "{closed:?}");
    let client = world.returns(away).await;
    if request.is_none() {
        erased(away, message).await;
    } else {
        gone(away, message).await;
        let erasure = away.endpoint.erasure(message).await.unwrap();
        assert_eq!(erasure, Erasure::Held);
    }
    sdk::eventually(&away.endpoint, || async {
        world
            .trouble(away)
            .await
            .regressions
            .iter()
            .any(|(loss, _)| {
                loss.space == Some(space) && (until != Until::Parked || !loss.only_told())
            })
    })
    .await;
    let trouble = world.trouble(away).await;
    assert!(trouble.contradiction.is_none(), "{trouble:?}");
    assert!(away.endpoint.body(message).await.is_err());
    assert!(away.endpoint.body(kept).await.is_ok());
    client.close().await;
    broker.stop().await;

    let broker = world.runs(&complete).await;
    let client = world.returns(away).await;
    erased(away, message).await;
    // The burn-only read also established a signed length beyond the
    // surviving log. This device never saw those messages, so even the
    // complete backup cannot prove they are the same ones (§19).
    if until != Until::Parked {
        sdk::eventually(&away.endpoint, || async {
            world.trouble(away).await.regressions.is_empty()
        })
        .await;
    }
    let trouble = world.trouble(away).await;
    if until == Until::Parked {
        let loss = &trouble.regressions[0].0;
        assert_eq!(loss.space, Some(space));
        assert!(loss.held > loss.broker, "{trouble:?}");
    }
    assert!(trouble.contradiction.is_none(), "{trouble:?}");
    client.close().await;
    broker.stop().await;
}

/// `member` ends a secret of theirs in `space`.
async fn ends_a_secret(member: &sdk::Member, client: &BrokerClient, space: SpaceId) {
    use rtk_broker::wire::{RevokeSubmit, SecretRevocationAck};
    let handle = rtk_types::SecretHandleId::from_bytes([7; 16]);
    let end = RevokeSubmit {
        id: rtk_proto::RevocationId::from_bytes([8; 16]),
        target: rtk_proto::RevocationTarget::Secret { space, handle },
        compromised_since: None,
        requested_at: member.endpoint.now(),
    };
    let answer: SecretRevocationAck = client.request(&end, WAIT).await.unwrap();
    assert!(matches!(answer, SecretRevocationAck::Committed { .. }));
}

/// The other decisions that members read in the log: the forced end of a request, the end of a
/// secret, and a new policy. Each has its place in the journal, so the space goes on, and a device
/// that has such a notice as its last item meets the same one after the restore.
async fn decisions_come_back_as_they_were(backend: Backend, secret_last: bool) {
    let Some((world, broker, [author, reader])) = World::new(backend).await else {
        return;
    };
    let (space, owner, guest) = (world.space, &world.owner, &world.guest);
    let (asked, request) = world
        .owner_asked_until(&author, BurnTrigger::OnDisputeClose)
        .await;
    reader.close().await;
    author.close().await;
    broker.stop().await;
    let older = common::older_primary(&world.env).await;

    let broker = world.runs(&Stores::main(&world.env)).await;
    let author = world.returns(owner).await;
    let reader = world.returns(guest).await;
    let endpoint = &owner.endpoint;
    endpoint
        .force_close_request(&author, space, request)
        .await
        .unwrap();
    for secret in [!secret_last, secret_last] {
        if secret {
            ends_a_secret(owner, &author, space).await;
        } else {
            let enable = rtk_broker::floor::FloorAction::Enable;
            endpoint.floor(&author, space, enable).await.unwrap();
        }
    }
    for member in [owner, guest] {
        sdk::eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().cursor.0 >= asked.seq.0 + 3
        })
        .await;
    }
    author.close().await;
    reader.close().await;
    broker.stop().await;
    // Restored later than the notices' own time.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let broker = world.runs(&older).await;
    assert_eq!(broker.report.closed_spaces, []);
    let author = world.returns(owner).await;
    let reader = world.returns(guest).await;
    for member in [owner, guest] {
        let trouble = world.trouble(member).await;
        assert!(
            trouble.contradiction.is_none() && trouble.regressions.is_empty(),
            "{trouble:?}"
        );
    }
    let disable = rtk_broker::floor::FloorAction::Disable;
    endpoint.floor(&author, space, disable).await.unwrap();
    let after = world.owner_said(&author, "after the restore").await;
    holds(guest, after).await;
    author.close().await;
    reader.close().await;
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_deletes_sqlite() {
    a_closed_space_deletes(Backend::Sqlite).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_deletes_postgres() {
    a_closed_space_deletes(Backend::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deletion_accounts_for_the_loss_sqlite() {
    a_deletion_accounts_for_the_loss(Backend::Sqlite).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deletion_accounts_for_the_loss_postgres() {
    a_deletion_accounts_for_the_loss(Backend::Postgres).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_deletes_on_time_sqlite() {
    a_closed_space_deletes_what_its_trigger_ended(Backend::Sqlite, Until::Time).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_deletes_on_time_postgres() {
    a_closed_space_deletes_what_its_trigger_ended(Backend::Postgres, Until::Time).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_deletes_on_acknowledged_sqlite() {
    a_closed_space_deletes_what_its_trigger_ended(Backend::Sqlite, Until::Acknowledged).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_deletes_on_acknowledged_postgres() {
    a_closed_space_deletes_what_its_trigger_ended(Backend::Postgres, Until::Acknowledged).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parked_deletion_gets_its_receipts_sqlite() {
    a_closed_space_deletes_what_its_trigger_ended(Backend::Sqlite, Until::Parked).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parked_deletion_gets_its_receipts_postgres() {
    a_closed_space_deletes_what_its_trigger_ended(Backend::Postgres, Until::Parked).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_deletes_on_space_close_sqlite() {
    a_closed_space_deletes_what_its_trigger_ended(Backend::Sqlite, Until::SpaceClose).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_deletes_on_space_close_postgres() {
    a_closed_space_deletes_what_its_trigger_ended(Backend::Postgres, Until::SpaceClose).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_deletes_on_operational_close_sqlite() {
    a_closed_space_deletes_what_its_trigger_ended(Backend::Sqlite, Until::OperationalClose).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_deletes_on_operational_close_postgres() {
    a_closed_space_deletes_what_its_trigger_ended(Backend::Postgres, Until::OperationalClose).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_deletes_on_dispute_close_sqlite() {
    a_closed_space_deletes_what_its_trigger_ended(Backend::Sqlite, Until::DisputeClose).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_space_deletes_on_dispute_close_postgres() {
    a_closed_space_deletes_what_its_trigger_ended(Backend::Postgres, Until::DisputeClose).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decisions_come_back_as_they_were_with_a_policy_last_sqlite() {
    decisions_come_back_as_they_were(Backend::Sqlite, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decisions_come_back_as_they_were_with_a_policy_last_postgres() {
    decisions_come_back_as_they_were(Backend::Postgres, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decisions_come_back_as_they_were_with_a_secret_last_sqlite() {
    decisions_come_back_as_they_were(Backend::Sqlite, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn decisions_come_back_as_they_were_with_a_secret_last_postgres() {
    decisions_come_back_as_they_were(Backend::Postgres, true).await;
}

/// PRD §4.6, §19: a device that came back from a backup of its own meets a server that did too. Its
/// request to be let back in would take the position of a message that the others hold, so it waits
/// until the record is whole, learns that by itself, and is let in then.
async fn a_returning_device_waits_for_the_record(backend: Backend) {
    let Some((mut world, broker, [author, reader])) = World::new(backend).await else {
        return;
    };
    let space = world.space;
    author.close().await;
    reader.close().await;
    broker.stop().await;
    let older = common::older_primary(&world.env).await;

    let complete = Stores::main(&world.env);
    let broker = world.runs(&complete).await;
    let author = world.returns(&world.owner).await;
    let reader = world.returns(&world.guest).await;
    let kept = world.owner_said(&author, "after the backup").await;
    holds(&world.guest, kept).await;
    reader.synchronize_burns().await.unwrap();
    let snapshot = world.guest.snapshot();
    let last = world
        .says(&world.guest, space, "newer than the device")
        .await;
    reader.wait_accepted(last, WAIT).await.unwrap();
    author.flush();
    reader.close().await;
    author.close().await;
    world.guest.restore(&world.pki, &snapshot).await;
    // It learns here that it was restored, and nobody answers it.
    let reader = world.connects(&world.guest).await;
    sdk::eventually(&world.guest.endpoint, || async {
        world.guest.endpoint.space_info(space).await.unwrap().state
            == rtk_sdk::SpaceState::Rejoining
    })
    .await;
    reader.close().await;
    broker.stop().await;

    let broker = world.runs(&older).await;
    let reader = world.connects(&world.guest).await;
    for _ in 0..2 {
        world.guest.endpoint.drive_rejoin(&reader).await.unwrap();
    }
    let trouble = world.trouble(&world.guest).await;
    assert!(
        trouble
            .regressions
            .iter()
            .any(|(loss, _)| loss.space == Some(space) && loss.held > loss.broker),
        "{trouble:?}"
    );
    let author = world.returns(&world.owner).await;
    sdk::eventually(&world.owner.endpoint, || async {
        !world.trouble(&world.owner).await.regressions.is_empty()
    })
    .await;
    let trouble = world.trouble(&world.owner).await;
    assert!(
        trouble.contradiction.is_none(),
        "nothing took the position of a message the owner holds: {trouble:?}"
    );
    author.close().await;
    reader.close().await;
    broker.stop().await;

    let broker = world.runs(&complete).await;
    let author = world.returns(&world.owner).await;
    let reader = world.connects(&world.guest).await;
    sdk::eventually(&world.guest.endpoint, || async {
        let _ = world.guest.endpoint.drive_rejoin(&reader).await;
        let _ = world.owner.endpoint.drive_readmissions(&author).await;
        world.guest.endpoint.space_info(space).await.unwrap().state == rtk_sdk::SpaceState::Active
    })
    .await;
    let trouble = world.trouble(&world.guest).await;
    assert!(trouble.regressions.is_empty(), "{trouble:?}");
    author.close().await;
    reader.close().await;
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_returning_device_waits_for_the_record_sqlite() {
    a_returning_device_waits_for_the_record(Backend::Sqlite).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_returning_device_waits_for_the_record_postgres() {
    a_returning_device_waits_for_the_record(Backend::Postgres).await;
}

async fn read_credit(backend: Backend) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(common::now()));
    let Some((world, broker, [author, reader])) =
        World::with_clock(backend, Some(clock.clone())).await
    else {
        return;
    };
    let (space, owner) = (world.space, &world.owner);
    // The enrollment fixture supplied a synthetic two-entry transparency
    // head. Advance the real log beyond it before refreshing from the broker.
    let third = world.env.org.identity();
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(third.principal),
            common::kt_entry_of(third.principal, &third.credential, &[&third.certificate]),
        )
        .await;
    let before = world.owner_said(&author, "before").await;
    reader.close().await;
    author.close().await;
    broker.stop().await;
    let backup = common::older_primary(&world.env).await;
    let broker = world.runs(&Stores::main(&world.env)).await;
    let author = world.returns(owner).await;
    let lost = world.owner_said(&author, "missing").await;
    world.owner_deletes(&author, before).await;
    assert!(owner.endpoint.space_info(space).await.unwrap().cursor >= lost.seq);
    author.close().await;
    broker.stop().await;

    clock.advance(DurationMs::from_mins(6));
    let broker = world.runs(&backup).await;
    assert_eq!(broker.report.closed_spaces.len(), 1);
    let author = world.connects(owner).await;
    assert!(!owner.endpoint.has_read_lately(space).await.unwrap());
    author.refresh_authority().await.unwrap();
    assert!(owner.endpoint.has_read_lately(world.other).await.unwrap());
    assert!(!owner.endpoint.has_read_lately(space).await.unwrap());
    author.close().await;
    broker.stop().await;
}

async fn accepted_report(backend: Backend) {
    let Some((world, broker, [author, reader])) = World::new(backend).await else {
        return;
    };
    let (space, guest) = (world.space, &world.guest);
    let deleted = world.owner_said(&author, "deleted").await;
    holds(guest, deleted).await;
    reader.close().await;
    let unread = world.owner_said(&author, "still here").await;
    author.close().await;
    broker.stop().await;
    let backup = common::older_primary(&world.env).await;
    let broker = world.runs(&Stores::main(&world.env)).await;
    let author = world.returns(&world.owner).await;
    world.owner_said(&author, "lost").await;
    world.owner_deletes(&author, deleted).await;
    author.close().await;
    broker.stop().await;

    let broker = world.runs(&backup).await;
    let reader = world.connects(guest).await;
    reader.synchronize_burns().await.unwrap();
    assert!(world.trouble(guest).await.regressions[0].0.only_told());
    assert!(guest.endpoint.body(unread).await.is_err());
    let proposal = guest
        .endpoint
        .propose_acknowledgment(rtk_sdk::Acknowledge::Regression(Some(space)))
        .await
        .unwrap();
    guest
        .endpoint
        .confirm_recovery(proposal, sdk::confirmed(guest, proposal).await)
        .await
        .unwrap();
    let accepted = world.trouble(guest).await.regressions[0].1.unwrap();
    reader.close().await;

    let state = tempfile::tempdir().unwrap();
    let runtime = rtkd_core::endpoint::EndpointRuntime::from_endpoint(
        guest.endpoint.clone(),
        world.pki.release.clone(),
        world.pki.root.verifying_key(),
        state.path().to_owned(),
        None,
    )
    .await
    .unwrap();
    let api = api::Api::start(state.path(), std::sync::Arc::new(runtime)).await;
    let view = api::completed(
        api.call::<rtk_api::ops::SpaceRecovery>(&rtk_api::dto::SpaceRequest { space })
            .await,
    );
    api.close().await;
    let reader = world.returns(guest).await;
    holds(guest, unread).await;
    assert_eq!(world.trouble(guest).await.regressions[0].1, Some(accepted));
    let guidance = &view.broker_regressions[0].guidance;
    assert!(
        guidance.contains("can still arrive") && guidance.contains("waits"),
        "{guidance}"
    );
    reader.close().await;
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_log_gives_no_fresh_credit_sqlite() {
    read_credit(Backend::Sqlite).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_log_gives_no_fresh_credit_postgres() {
    read_credit(Backend::Postgres).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accepting_a_report_keeps_the_surviving_prefix_sqlite() {
    accepted_report(Backend::Sqlite).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn accepting_a_report_keeps_the_surviving_prefix_postgres() {
    accepted_report(Backend::Postgres).await;
}

/// A sealed role restriction behind a lost message leaves a restore gap, never a
/// space closure. Reopening the same primary must still be able to load it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_journaled_role_edit_after_a_gap_survives_two_restarts() {
    let (world, broker, [author, reader]) = World::new(Backend::Sqlite).await.unwrap();
    let space = world.space;
    let owner = &world.owner.endpoint;
    let role = |expected, holders| rtk_sdk::RoleWrite {
        role: "helpers".into(),
        expected: rtk_types::Generation(expected),
        rights: [rtk_policy::Right::new("burn").unwrap()].into(),
        constraints: Default::default(),
        holders,
        parents: Vec::new(),
        expires: None,
        reason: "change helpers".into(),
        stop: Default::default(),
    };
    let create = owner
        .write_role(
            space,
            role(0, [world.guest.principal].into()),
            rtk_sdk::RoleMutation::Create,
        )
        .await
        .unwrap();
    author.wait_accepted(create, WAIT).await.unwrap();
    sdk::eventually(owner, || async {
        owner.role_record(space, "helpers".into()).await.is_ok()
    })
    .await;
    reader.close().await;
    author.close().await;
    broker.stop().await;
    let older = common::older_primary(&world.env).await;
    let broker = world.runs(&Stores::main(&world.env)).await;
    let author = world.returns(&world.owner).await;
    let lost = world.owner_said(&author, "after backup").await;
    let edit = owner
        .write_role(
            space,
            role(1, Default::default()),
            rtk_sdk::RoleMutation::Edit,
        )
        .await
        .unwrap();
    let changed = author.wait_accepted(edit, WAIT).await.unwrap();
    assert!(changed > lost.seq);
    author.close().await;
    broker.stop().await;
    for _ in 0..2 {
        let restored = world.runs(&older).await;
        assert_eq!(restored.report.closed_spaces, [(space, lost.seq)]);
        restored.stop().await;
    }
}

/// PRD §7.9: a server starts under a new sequencer generation, and the key that a device keeps for
/// files names the one before. A file message sealed until then still goes out, and a file in a
/// message from before is still read, although nothing else was said in the space since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_are_sent_and_read_after_the_server_started_again() {
    let (world, broker, [author, reader]) = World::new(Backend::Sqlite).await.unwrap();
    let space = world.space;
    let owner = &world.owner.endpoint;
    let guest = &world.guest.endpoint;
    let thread = owner.space_info(space).await.unwrap().main_thread;
    let upload = async |bytes: [u8; 16]| {
        owner
            .prepare_attachment(
                space,
                std::io::Cursor::new(bytes.to_vec()),
                "notes.bin".into(),
                "application/octet-stream".into(),
                4096,
                &author,
            )
            .await
            .unwrap()
    };
    let with_files = |text: &str, files| {
        let text = rtk_proto::TextPayload {
            text: text.into(),
            supersedes: None,
        };
        let mut compose = Compose::new(space, thread, rtk_proto::Payload::Text(text));
        compose.attachments = files;
        compose
    };
    let files = vec![upload([1; 16]).await, upload([2; 16]).await];
    let sent = owner.send(with_files("two files", files)).await.unwrap();
    author.wait_accepted(sent, WAIT).await.unwrap();
    let message = owner.sent_ref(sent).await.unwrap();
    holds(&world.guest, message).await;
    let first = guest.read_attachment(message, 0, 4096, &reader).await;
    assert_eq!(first.unwrap().as_slice(), [1; 16]);
    // Uploaded to the server that stops, and handed over to the one that starts.
    let waiting = with_files("one more", vec![upload([3; 16]).await]);
    reader.close().await;
    author.close().await;
    let waiting = owner.send(waiting).await.unwrap();
    broker.stop().await;

    let broker = world.runs(&Stores::main(&world.env)).await;
    let reader = world.connects(&world.guest).await;
    let second = guest.read_attachment(message, 1, 4096, &reader).await;
    assert_eq!(second.unwrap().as_slice(), [2; 16]);
    let author = world.connects(&world.owner).await;
    author.wait_accepted(waiting, WAIT).await.unwrap();
    let message = owner.sent_ref(waiting).await.unwrap();
    holds(&world.guest, message).await;
    let third = guest.read_attachment(message, 0, 4096, &reader).await;
    assert_eq!(third.unwrap().as_slice(), [3; 16]);
    reader.close().await;
    author.close().await;
    broker.stop().await;
}

/// PRD §§7.6, 19. The messages come back from a backup made before the server replaced its keys,
/// beside the present journals. The server completes them from records that two keys signed, and a
/// device expelled since then stays out. With the private keys of that backup it doesn't start.
async fn a_backup_from_before_a_key_change_comes_back(backend: Backend) {
    let Some((world, broker, [author, reader])) = World::new(backend).await else {
        return;
    };
    let (env, space) = (&world.env, world.space);
    let listen = broker.addr;
    let expelled = env.org.identity();
    let mut entry = common::kt_entry_of(
        expelled.principal,
        &expelled.credential,
        &[&expelled.certificate],
    );
    let mut operator = common::Client::connect(listen, &env.ca, &env.org.identity()).await;
    let first = publish(env, &mut operator, entry.clone(), None).await;
    common::Client::connect(listen, &env.ca, &expelled)
        .await
        .close()
        .await;
    operator.close().await;
    let before = world.owner_said(&author, "under the first key").await;
    holds(&world.guest, before).await;
    reader.close().await;
    author.close().await;
    broker.stop().await;
    let older = common::older_primary(env).await;

    // The launcher reads its keys from the directory that the server in this process only used.
    let main = Stores::main(env);
    let state = env.path(&main.state);
    common::private_file(&state.join("broker.seed"), &env.seed);
    rtk_broker::place::claim(&state, &state.canonicalize().unwrap()).unwrap();
    let configure = |stores: &Stores| {
        let trust = world.options.trust.as_ref().unwrap();
        let anchors: Vec<_> = trust.iter().collect();
        let file = common::write_config_for(env, &state, stores, &anchors, "");
        let text = std::fs::read_to_string(&file).unwrap();
        let anywhere = "listen = \"127.0.0.1:0\"";
        assert_eq!(text.matches(anywhere).count(), 1);
        let here = format!("listen = \"{listen}\"");
        std::fs::write(&file, text.replace(anywhere, &here)).unwrap();
        file
    };
    let config = configure(&main);
    let change = {
        let config = rtk_broker::BrokerConfig::load(&config).unwrap();
        let held = rtk_broker::place::hold(&state).unwrap().unwrap();
        rtk_broker::change_keys(&config, None, &held, |_| Ok(()))
            .await
            .unwrap()
    };
    let old = change.verify().unwrap().previous;

    let changed = common::Process::spawn(&config, None, false).await;
    assert_eq!(changed.mode, "Serving");
    let mut operator = common::Client::connect(listen, &env.ca, &env.org.identity()).await;
    entry.devices.clear();
    publish(env, &mut operator, entry, Some(first.entry)).await;
    operator.close().await;
    changed.stop().await;

    let config = configure(&older);
    let restored = common::Process::spawn(&config, None, true).await;
    assert_eq!(restored.mode, "Serving");
    assert_eq!(
        common::Client::establish(listen, &env.ca, &expelled, common::Binding::Exporter)
            .await
            .err(),
        Some(rtk_types::Outcome::NotAdmitted)
    );
    // Their log names independent witnesses, so their operators hand these members the change.
    for member in [&world.owner, &world.guest] {
        let line = rtk_broker::KeyLine::new(vec![change.clone()]);
        let present = member.endpoint.take_server_changes(old, line).await;
        assert_eq!(present.unwrap(), change.verify().unwrap().broker);
    }
    let author = world.returns(&world.owner).await;
    let reader = world.returns(&world.guest).await;
    let after = world.owner_said(&author, "after the restore").await;
    holds(&world.guest, after).await;
    let answer = world.says(&world.guest, space, "an answer").await;
    reader.wait_accepted(answer, WAIT).await.unwrap();
    reader.close().await;
    author.close().await;
    restored.stop().await;

    let present = std::fs::read(state.join("broker.seed")).unwrap();
    common::private_file(&state.join("broker.seed"), &env.seed);
    let program = rtk_testkit::bin_path("rtk-broker", "rtk-broker");
    let started = tokio::process::Command::new(program)
        .arg(&config)
        .kill_on_drop(true)
        .output();
    let refused = tokio::time::timeout(WAIT, started).await.unwrap().unwrap();
    assert!(!refused.status.success());
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(said.contains("fenced"), "{said}");
    common::private_file(&state.join("broker.seed"), &present);
    let again = common::Process::spawn(&config, None, false).await;
    assert_eq!(again.mode, "Serving");
    again.stop().await;
}

/// The organization's identity authority publishes `entry`.
async fn publish(
    env: &Env,
    client: &mut common::Client,
    entry: rtk_kt::KtEntry,
    previous: Option<[u8; 32]>,
) -> rtk_broker::wire::KtPublished {
    let publication = env.org.sign_kt(rtk_broker::wire::KtPublication {
        org: env.org.id,
        entry,
        previous,
        journal: 0,
        issued_at: common::now(),
    });
    let reply = client
        .call(&rtk_broker::wire::KtPublish { publication })
        .await;
    common::open_or_refusal(&reply).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_from_before_a_key_change_comes_back_sqlite() {
    a_backup_from_before_a_key_change_comes_back(Backend::Sqlite).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_from_before_a_key_change_comes_back_postgres() {
    a_backup_from_before_a_key_change_comes_back(Backend::Postgres).await;
}

/// PRD §5.1: files wait on this device while the server is away. A message that went out without
/// them, or one that never went out, would both be seen by the other member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_queued_while_the_server_was_away_arrive_with_their_message() {
    let (world, broker, [author, reader]) = World::new(Backend::Sqlite).await.unwrap();
    let space = world.space;
    let owner = &world.owner.endpoint;
    let thread = owner.space_info(space).await.unwrap().main_thread;
    let compose = |text: &str| {
        let text = rtk_proto::TextPayload {
            text: text.into(),
            supersedes: None,
        };
        Compose::new(space, thread, rtk_proto::Payload::Text(text))
    };
    reader.close().await;
    broker.stop().await;
    // More than one chunk, and more than one file.
    let contents = [vec![7; 150_000], vec![8; 16]];
    let mut with_files = compose("two files");
    for bytes in &contents {
        let file = owner
            .prepare_or_queue_attachment(
                space,
                std::io::Cursor::new(bytes.clone()),
                "notes.bin".into(),
                "application/octet-stream".into(),
                1 << 20,
                Some(&author),
            )
            .await
            .unwrap();
        with_files.attachments.push(file);
    }
    author.close().await;
    let sent = owner.send(with_files).await.unwrap();
    let after = owner.send(compose("after them")).await.unwrap();
    // They wait for the upload, not only for the server.
    let broker = world.runs(&Stores::main(&world.env)).await;
    let author = world.connects(&world.owner).await;
    assert!(matches!(
        owner.outbox_status(sent).await.unwrap(),
        OutboxStatus::Queued
    ));
    author.upload_unsent_files().await.unwrap();
    author.wait_accepted(sent, WAIT).await.unwrap();
    author.wait_accepted(after, WAIT).await.unwrap();
    let message = owner.sent_ref(sent).await.unwrap();
    let reader = world.connects(&world.guest).await;
    holds(&world.guest, message).await;
    for (index, bytes) in contents.iter().enumerate() {
        let read = world
            .guest
            .endpoint
            .read_attachment(message, index, 1 << 20, &reader)
            .await;
        assert_eq!(read.unwrap().as_slice(), bytes.as_slice());
    }
    reader.close().await;
    author.close().await;
    broker.stop().await;
}

/// §19. No authority change reveals the lost text. A member brings back
/// just the server's signature. The protection must survive that session.
async fn a_member_proves_a_lost_suffix(backend: Backend, signed_length: bool) {
    let Some((world, broker, [author, reader])) = World::new(backend).await else {
        return;
    };
    let space = world.space;
    author.close().await;
    reader.close().await;
    broker.stop().await;
    let older = common::older_primary(&world.env).await;
    let original = Stores::main(&world.env);
    let broker = world.runs(&original).await;
    let author = world.returns(&world.owner).await;
    let message = world.owner_said(&author, "kept on the device").await;
    if signed_length {
        author.synchronize_burns().await.unwrap();
    }
    author.close().await;
    broker.stop().await;

    let broker = world.runs(&older).await;
    assert!(broker.report.closed_spaces.is_empty());
    let author = world.returns(&world.owner).await;
    let view = world.owner.endpoint.message_view(message).await.unwrap();
    assert_eq!(view.text.as_deref(), Some("kept on the device"));
    assert!(
        view.disclosures
            .unwrap()
            .limits
            .iter()
            .any(|line| line.contains("restored server no longer holds"))
    );
    author.close().await;
    broker.stop().await;

    let broker = world.runs(&older).await;
    assert_eq!(broker.report.closed_spaces, [(space, message.seq)]);
    let reader = world.returns(&world.guest).await;
    assert!(
        world
            .trouble(&world.guest)
            .await
            .regressions
            .iter()
            .any(|(loss, _)| loss.space == Some(space))
    );
    assert!(
        world
            .guest
            .endpoint
            .history_entry(message)
            .await
            .unwrap()
            .is_none()
    );
    reader.close().await;
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_returns_a_delivery_after_sqlite_restore() {
    a_member_proves_a_lost_suffix(Backend::Sqlite, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_returns_a_signed_length_after_postgres_restore() {
    a_member_proves_a_lost_suffix(Backend::Postgres, true).await;
}
