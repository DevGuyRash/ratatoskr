//! A member that was away while a message burned, or that a message was not addressed to, still
//! gets everything that comes after it (PRD §6.4, §8.5, §8.6), through the production broker.
#![cfg(unix)]

#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_proto::{Audience, Payload, TextPayload};
use rtk_sdk::{BrokerClient, Compose, HistoryStatus, StateConfirmation};
use rtk_types::{BurnClass, BurnTrigger, DurationMs, MessageRef, Outcome, RetentionClass};
use support::{Fixture, WAIT, until};

struct Away {
    f: Fixture,
}

impl Away {
    async fn new() -> Self {
        Self {
            f: Fixture::new().await,
        }
    }
    fn endpoint(&self, member: usize) -> &rtk_sdk::Endpoint {
        self.f.members[member].endpoint()
    }
    async fn compose(&self, text: &str) -> Compose {
        let info = self.endpoint(0).space_info(self.f.space).await.unwrap();
        Compose::new(
            self.f.space,
            info.main_thread,
            Payload::Text(TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        )
    }
    async fn send(&self, compose: Compose) -> MessageRef {
        let id = self.endpoint(0).send(compose).await.unwrap();
        let client = self.f.members[0].sequencer().await.unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        self.endpoint(0).sent_ref(id).await.unwrap()
    }
    /// The second member's daemon loses its connection for good.
    async fn leave(&self) {
        self.f.members[1]
            .sequencer()
            .await
            .unwrap()
            .stop()
            .await
            .unwrap();
        // The session is gone once nothing reaches the member any more.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    async fn come_back(&self) -> BrokerClient {
        self.connect(1).await
    }
    async fn connect(&self, member: usize) -> BrokerClient {
        let provision: rtkd_core::endpoint::RemoteBrokerProvision = rtk_codec::from_slice(
            &std::fs::read(self.f.dirs[member].path().join("remote-broker.rce")).unwrap(),
        )
        .unwrap();
        let connector = rtkd_core::endpoint::remote_connector(
            &self.f.address,
            provision.ca.clone(),
            provision.addresses.clone(),
        )
        .unwrap();
        let client = BrokerClient::start_bootstrap(self.endpoint(member).clone(), connector);
        client.connected(WAIT).await.unwrap();
        // The daemon releases its cursors and its outbox once its broker session is set up.
        client.flush();
        client
    }
    async fn reads(&self, member: usize, message: MessageRef) {
        let read = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            while self.endpoint(member).body(message).await.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await;
        let cursor = self
            .endpoint(member)
            .space_info(self.f.space)
            .await
            .unwrap()
            .cursor;
        assert!(
            read.is_ok(),
            "member {member} stopped at {cursor:?} and never got {:?}",
            message.seq
        );
    }
    async fn status(&self, member: usize, message: MessageRef) -> Option<HistoryStatus> {
        self.endpoint(member)
            .history_entry(message)
            .await
            .unwrap()
            .map(|entry| entry.status)
    }
    async fn burned(&self, message: MessageRef) {
        until(async || self.status(0, message).await == Some(HistoryStatus::Burned)).await;
    }
}

#[derive(Clone, Copy)]
enum By {
    Request,
    Expiry,
}

/// While the second member is away, `count` messages burn; then it comes back.
async fn burned_while_away(by: By, count: usize) {
    let away = Away::new().await;
    let before = away.send(away.compose("before").await).await;
    away.reads(1, before).await;
    away.leave().await;
    let mut gone = Vec::new();
    for index in 0..count {
        let mut compose = away.compose(&format!("brief {index}")).await;
        if let By::Expiry = by {
            compose.burn = Some(rtk_proto::HeaderBurnClass {
                triggers: BurnClass::new([BurnTrigger::AfterDuration {
                    after: DurationMs::from_secs(1),
                }]),
                hide_until_floor: false,
            });
        }
        gone.push(away.send(compose).await);
    }
    for message in &gone {
        if let By::Request = by {
            let request = away.endpoint(0).request_burn(*message).await.unwrap();
            let client = away.f.members[0].sequencer().await.unwrap();
            client.burn(request).await.unwrap();
        }
        away.burned(*message).await;
    }
    let after = away.send(away.compose("after").await).await;
    let mut client = away.come_back().await;
    away.reads(1, after).await;
    for message in &gone {
        assert_eq!(
            away.status(1, *message).await,
            Some(HistoryStatus::Burned),
            "{:?}",
            message.seq
        );
        assert!(matches!(
            rtk_types::HasOutcome::outcome(&away.endpoint(1).body(*message).await.unwrap_err()),
            Outcome::TargetBurned | Outcome::BurnedBeforeDelivery
        ));
    }
    assert_eq!(
        away.endpoint(1)
            .state_confirmation(away.f.space)
            .await
            .unwrap(),
        StateConfirmation::Confirmed
    );
    if count > 0 {
        // The burned message was the last thing in the space when the member came back once more.
        client.close().await;
        let last = away.send(away.compose("last").await).await;
        let request = away.endpoint(0).request_burn(last).await.unwrap();
        let sender = away.f.members[0].sequencer().await.unwrap();
        sender.burn(request).await.unwrap();
        client = away.come_back().await;
        until(async || away.status(1, last).await == Some(HistoryStatus::Burned)).await;
    }
    let live = away.send(away.compose("live again").await).await;
    away.reads(1, live).await;
    client.close().await;
    away.f.close().await;
}

/// The same journey without a burn, so that a failure above is the burn's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_was_away_catches_up() {
    burned_while_away(By::Request, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_explicit_burn_while_a_member_is_away_holds_nothing_up() {
    burned_while_away(By::Request, 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expiry_while_a_member_is_away_holds_nothing_up() {
    burned_while_away(By::Expiry, 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn several_burned_messages_in_a_row_hold_nothing_up() {
    burned_while_away(By::Request, 5).await;
}

/// PRD §6.3: the audience is in the header, and the others learn that much and no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_for_somebody_else_holds_nothing_up() {
    let away = Away::new().await;
    let mut compose = away.compose("not for the second member").await;
    compose.audience = Audience::Principals([away.f.members[0].principal()].into());
    let private = away.send(compose).await;
    let after = away.send(away.compose("for everybody").await).await;
    away.reads(1, after).await;
    assert_eq!(
        away.status(1, private).await,
        Some(HistoryStatus::NotAddressed)
    );
    away.f.close().await;
}

/// PRD §8.1, §8.4: a space whose messages last one minute, through the local API. What members
/// say expires while one of them is away. What the space itself agreed on does not, so the member
/// comes back with nothing missing and still vouches for the space's state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_minute_space_keeps_its_own_state_for_a_member_that_was_away() {
    let away = Away::new().await;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    let space = away.f.space;
    let generation = away
        .endpoint(0)
        .space_info(space)
        .await
        .unwrap()
        .policy_generation;
    let mut envelope = EnvelopeRequest {
        space,
        if_generation: generation,
        retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(7))).unwrap(),
        allowed_triggers: vec![BurnTriggerKind::AfterDuration],
        default_burn: Some(BurnTrigger::AfterDuration {
            after: DurationMs::from_secs(60),
        }),
        compact_tombstones: false,
        force_mls_update: false,
        reporting: true,
        auditor: None,
    };
    let set = api::completed(owner.call::<ops::SpacePolicySetEnvelope>(&envelope).await);
    until(async || {
        away.endpoint(1)
            .space_info(space)
            .await
            .unwrap()
            .policy_generation
            == set.generation
    })
    .await;
    away.leave().await;
    // It names no trigger of its own: the space's default applies.
    let gone = away.send(away.compose("for a minute").await).await;
    envelope.if_generation = set.generation;
    envelope.retention =
        RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(6))).unwrap();
    let changed = api::completed(owner.call::<ops::SpacePolicySetEnvelope>(&envelope).await);
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    away.burned(gone).await;
    let after = away.send(away.compose("after").await).await;
    let client = away.come_back().await;
    away.reads(1, after).await;
    assert_eq!(away.status(1, gone).await, Some(HistoryStatus::Burned));
    let info = away.endpoint(1).space_info(space).await.unwrap();
    assert_eq!(info.policy_generation, changed.generation);
    assert_eq!(
        away.endpoint(1).state_confirmation(space).await.unwrap(),
        StateConfirmation::Confirmed
    );
    client.close().await;
    owner.close().await;
    away.f.close().await;
}

/// PRD §8.1, §7.7: the ceiling takes every message, a role change among them. A member that was
/// away for longer knows that it misses one: it says so, vouches for nothing, and once another
/// member answers with a different state it stops in this space instead of acting on the old role.
/// Nobody else is held up. While nobody can answer, it stays unconfirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_change_past_the_ceiling_is_missed_openly() {
    let away = Away::new().await;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    let space = away.f.space;
    let generation = away
        .endpoint(0)
        .space_info(space)
        .await
        .unwrap()
        .policy_generation;
    let set = api::completed(
        owner
            .call::<ops::SpacePolicySetEnvelope>(&EnvelopeRequest {
                space,
                if_generation: generation,
                retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(20)))
                    .unwrap(),
                allowed_triggers: Vec::new(),
                default_burn: None,
                compact_tombstones: false,
                force_mls_update: true,
                reporting: true,
                auditor: None,
            })
            .await,
    );
    until(async || {
        away.endpoint(1)
            .space_info(space)
            .await
            .unwrap()
            .policy_generation
            == set.generation
    })
    .await;
    away.leave().await;
    owner
        .call::<ops::RoleCreate>(&RoleWriteRequest {
            space,
            role: "unheard".into(),
            if_generation: rtk_types::Generation(0),
            rights: vec![rtk_policy::Right::new("send").unwrap()],
            constraints: Vec::new(),
            holders: vec![away.f.members[1].principal()],
            parents: Vec::new(),
            expires: None,
            reason: "while one member is away".into(),
            stop: Vec::new(),
        })
        .await;
    let role = RoleRequest {
        space,
        role: "unheard".into(),
    };
    until(async || {
        matches!(
            owner.call::<ops::RoleGet>(&role).await.reply,
            Reply::Completed { .. }
        )
    })
    .await;
    let changed = away.endpoint(0).space_info(space).await.unwrap().cursor;
    tokio::time::sleep(std::time::Duration::from_secs(25)).await;
    let owner_client = away.f.members[0].sequencer().await.unwrap();
    let after = away.send(away.compose("after").await).await;
    let client = away.come_back().await;
    away.reads(1, after).await;
    let missed = away.endpoint(1).state_confirmation(space).await.unwrap();
    assert!(
        matches!(missed, StateConfirmation::Unchecked { source, since }
            if source == away.f.members[1].principal() && since <= changed),
        "{missed:?}"
    );
    // The other member's daemon is gone: asking changes nothing, and nothing is assumed.
    owner_client.stop().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let asked = away
        .endpoint(1)
        .request_state_confirmations()
        .await
        .unwrap();
    assert_eq!(asked.len(), 1);
    client.flush();
    client.wait_accepted(asked[0], WAIT).await.unwrap();
    assert_eq!(
        away.endpoint(1).state_confirmation(space).await.unwrap(),
        missed
    );
    // It returns and answers.
    let owner_client = away.connect(0).await;
    until(async || {
        away.endpoint(1).space_info(space).await.unwrap().state == rtk_sdk::SpaceState::Contradicted
    })
    .await;
    assert_eq!(
        away.endpoint(0).space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    owner_client.close().await;
    client.close().await;
    owner.close().await;
    away.f.close().await;
}

/// An endpoint of an earlier version stopped at the burned position, with the notice held behind
/// it and nothing that ties the two together. It comes back by itself when it connects. Until
/// then, and whenever the broker claims a burn without proving it, `daemon.status` names the space
/// and the position (PRD §8.6, §21.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_already_stopped_there_recovers_when_it_connects() {
    let away = Away::new().await;
    let space = away.f.space;
    let member = api::Api::start(away.f.dirs[1].path(), away.f.members[1].clone()).await;
    let before = away.send(away.compose("before").await).await;
    away.reads(1, before).await;
    away.leave().await;
    let gone = away.send(away.compose("brief").await).await;
    let request = away.endpoint(0).request_burn(gone).await.unwrap();
    let annotation = away.f.members[0]
        .sequencer()
        .await
        .unwrap()
        .burn(request)
        .await
        .unwrap();
    away.burned(gone).await;
    let after = away.send(away.compose("after").await).await;
    let stopped = away.endpoint(1).space_info(space).await.unwrap().cursor;
    let proof = away.endpoint(0).message_tombstones(gone).await.unwrap();
    let notice = rtk_broker::wire::Notice::Burn(proof[0].statement.notice().unwrap());
    away.endpoint(1)
        .apply_initial_broker_notice(rtk_broker::wire::NoticeDeliver::new(
            annotation, notice, None,
        ))
        .await
        .unwrap();
    let held = async || api::completed(member.call::<ops::DaemonStatus>(&Empty {}).await).held;
    assert_eq!(
        held().await,
        Some(Held::Delivery {
            space,
            seq: gone.seq,
            outcome: Outcome::SignatureInvalid,
        })
    );
    // The earlier version recorded no more than the held notice.
    let database = rusqlite::Connection::open(away.f.dirs[1].path().join("endpoint.db")).unwrap();
    database.busy_timeout(WAIT).unwrap();
    assert_eq!(
        database
            .execute("DELETE FROM sdk_records WHERE kind='burned-ahead'", [])
            .unwrap(),
        1
    );
    drop(database);
    assert_eq!(
        away.endpoint(1).space_info(space).await.unwrap().cursor,
        stopped
    );
    let client = away.come_back().await;
    away.reads(1, after).await;
    assert_eq!(away.status(1, gone).await, Some(HistoryStatus::Burned));
    assert_eq!(held().await, None);
    client.close().await;
    member.close().await;
    away.f.close().await;
}
