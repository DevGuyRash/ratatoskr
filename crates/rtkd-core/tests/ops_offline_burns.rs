//! A member that was away while a message burned, or that a message was not addressed to, still
//! gets everything that comes after it (PRD §6.4, §8.5, §8.6), through the production broker.
#![cfg(unix)]

#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/identity.rs"]
#[allow(unused_imports)]
mod identity;
#[path = "support/governance.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_proto::{Audience, Payload, TextPayload};
use rtk_sdk::{BrokerClient, Compose, HistoryStatus, StateConfirmation};
use rtk_types::{
    BurnClass, BurnTrigger, DurationMs, HasOutcome, MessageRef, Outcome, RetentionClass,
};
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
    /// With a third member in the space.
    async fn of_three() -> Self {
        let away = Self {
            f: Fixture::with_members(3).await,
        };
        away.admit_third().await;
        away
    }
    async fn admit_third(&self) {
        let space = self.f.space;
        let (host, third) = (self.endpoint(0), self.endpoint(2));
        let principal = self.f.members[2].principal();
        let invitation = host.invite(space, principal).await.unwrap();
        let rtk_sdk::JoinDecision::Offer(offer) =
            third.consider_invitation(invitation).await.unwrap()
        else {
            panic!("test manifest allows admission")
        };
        let pending = host.admit(*offer).await.unwrap();
        let client = self.f.members[0].sequencer().await.unwrap();
        client.wait_accepted(pending.commit, WAIT).await.unwrap();
        let welcome = host.welcome(pending).await.unwrap();
        third.accept_welcome(welcome).await.unwrap();
        for member in 0..3 {
            until(async || {
                let info = self.endpoint(member).space_info(space).await.unwrap();
                info.members.contains(&principal)
            })
            .await;
        }
    }
    /// Let every message of the space live for `seconds` at most, and wait until `members` know.
    async fn ceiling(
        &self,
        owner: &api::Api,
        seconds: u64,
        members: std::ops::Range<usize>,
    ) -> rtk_types::Generation {
        let space = self.f.space;
        let generation = async |member: usize| {
            let info = self.endpoint(member).space_info(space).await.unwrap();
            info.policy_generation
        };
        let ceiling = Some(DurationMs::from_secs(seconds));
        let set = api::completed(
            owner
                .call::<ops::SpacePolicySetEnvelope>(&EnvelopeRequest {
                    existing_messages: None,
                    space,
                    if_generation: generation(0).await,
                    retention: RetentionClass::new(DurationMs::ZERO, ceiling).unwrap(),
                    allowed_triggers: Vec::new(),
                    default_burn: None,
                    compact_tombstones: false,
                    force_mls_update: true,
                    reporting: true,
                    auditor: None,
                })
                .await,
        );
        for member in members {
            until(async || generation(member).await == set.generation).await;
        }
        set.generation
    }
    /// The policy generation of the sequencer's that a message was sent under.
    async fn sent_under(&self, message: MessageRef) -> rtk_types::Generation {
        let trace = self.endpoint(0).message_trace(message).await.unwrap();
        trace.policy_generation
    }
    /// The ceiling of a minute takes `message` at every member, by a proof each of them checked,
    /// and holds nothing else against the space. Returns the generation that the burns name.
    async fn expires_everywhere(&self, message: MessageRef) -> rtk_types::Generation {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        let mut named = None;
        let accepted = self
            .endpoint(0)
            .history_entry(message)
            .await
            .unwrap()
            .unwrap()
            .at;
        let deadline = accepted.saturating_add(DurationMs::from_secs(60));
        for member in 0..3 {
            let endpoint = self.endpoint(member);
            until(async || self.status(member, message).await == Some(HistoryStatus::Burned)).await;
            let info = endpoint.space_info(self.f.space).await.unwrap();
            assert_eq!(info.state, rtk_sdk::SpaceState::Active, "member {member}");
            let unproven = endpoint.unproven_burn().await.unwrap();
            assert_eq!(unproven, None, "member {member}");
            let proofs = endpoint.message_tombstones(message).await.unwrap();
            let Some(rtk_proto::BurnAuthorization::Ceiling { policy_generation }) = proofs
                .first()
                .map(|proof| &proof.statement.burn_authorization)
            else {
                panic!("member {member} has no proof of a ceiling: {proofs:?}")
            };
            assert!(proofs[0].statement.time >= deadline);
            assert!(proofs[0].statement.time < deadline.saturating_add(DurationMs::from_secs(30)));
            if let Some(other) = named {
                assert_eq!(other, *policy_generation);
            }
            named = Some(*policy_generation);
        }
        named.unwrap()
    }
    /// After the burn of `gone`: the member returns, gets what followed, and its space goes on.
    async fn returns_past(&self, gone: MessageRef) {
        let after = self.send(self.compose("after").await).await;
        let client = self.come_back().await;
        self.reads(1, after).await;
        let state = self
            .endpoint(1)
            .space_info(self.f.space)
            .await
            .unwrap()
            .state;
        assert_eq!(state, rtk_sdk::SpaceState::Active);
        assert_eq!(self.status(1, gone).await, Some(HistoryStatus::Burned));
        client.close().await;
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
        self.accepted(0, id).await
    }
    async fn accepted(&self, member: usize, sent: rtk_sdk::OutboxId) -> MessageRef {
        let client = self.f.members[member].sequencer().await.unwrap();
        client.wait_accepted(sent, WAIT).await.unwrap();
        self.endpoint(member).sent_ref(sent).await.unwrap()
    }
    /// The second member's daemon loses its connection for good.
    async fn leave(&self) {
        self.disconnect(1).await;
    }
    async fn disconnect(&self, member: usize) {
        self.f.members[member]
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
        let client = self.connect_only(member).await;
        // The daemon releases its cursors and its outbox once its broker session is set up.
        client.flush();
        client
    }
    async fn connect_only(&self, member: usize) -> BrokerClient {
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
    let member = api::Api::start(away.f.dirs[1].path(), away.f.members[1].clone()).await;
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
        let request = MessageRequest { message: *message };
        let read = member.call::<ops::MessageRead>(&request).await.reply;
        assert!(
            matches!(
                read,
                Reply::Reported {
                    outcome: Outcome::BurnedBeforeDelivery,
                    ..
                }
            ),
            "{read:?}"
        );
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
    member.close().await;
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
        existing_messages: None,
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
/// away for longer knows that it misses one: it says so, vouches for nothing, holds its agents, and
/// asks to be let in again. Its person goes on until somebody does, and nobody else is held up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_change_past_the_ceiling_is_missed_openly() {
    let away = Away::new().await;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    let space = away.f.space;
    away.ceiling(&owner, 20, 0..2).await;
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
    let after = away.send(away.compose("after").await).await;
    let client = away.come_back().await;
    away.reads(1, after).await;
    let missed = away.endpoint(1).state_confirmation(space).await.unwrap();
    assert!(
        matches!(missed, StateConfirmation::Unchecked { source, since }
            if source == away.f.members[1].principal() && since <= changed),
        "{missed:?}"
    );
    // Its person reads in `rtk space get` why its agents start nothing there.
    let member = api::Api::start(away.f.dirs[1].path(), away.f.members[1].clone()).await;
    let shown = api::completed(member.call::<ops::SpaceGet>(&SpaceRequest { space }).await);
    let why = shown.agents_held.expect("its agents are held");
    assert!(why.contains("never read something"), "{why}");
    assert!(why.contains("a member who may invite"), "{why}");
    member.close().await;
    // The ceiling is proof that a copy may no longer be handed over.
    let asked = away
        .endpoint(1)
        .request_state_confirmations()
        .await
        .unwrap();
    assert!(asked.is_empty());
    let inviter = away.f.members[0].principal();
    let request = away.endpoint(1).rejoin_request(space, inviter).await;
    request.expect("it asks to be let in again");
    for member in 0..2 {
        assert_eq!(
            away.endpoint(member).space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Active
        );
    }
    client.close().await;
    owner.close().await;
    away.f.close().await;
}

/// PRD §4.6 step 4: only a member with `invite` lets a device in again. Where the one person who may
/// invite missed the change, nobody will come, so what they read says that and what helps.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_only_inviter_reads_that_nobody_can_let_them_in_again() {
    let away = Away::new().await;
    let space = away.f.space;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    let member = api::Api::start(away.f.dirs[1].path(), away.f.members[1].clone()).await;
    let principal = away.f.members[1].principal();
    let role = |name: &str, right: &str| RoleWriteRequest {
        space,
        role: name.into(),
        if_generation: rtk_types::Generation(0),
        rights: vec![rtk_policy::Right::new(right).unwrap()],
        constraints: Vec::new(),
        holders: vec![principal],
        parents: Vec::new(),
        expires: None,
        reason: "while the other is away".into(),
        stop: Vec::new(),
    };
    owner
        .call::<ops::RoleCreate>(&role("maker", "role:create"))
        .await;
    until(async || {
        let held = away.endpoint(1).authority_view(space, principal).await;
        held.is_ok_and(|held| held.rights.iter().any(|r| r.as_str() == "role:create"))
    })
    .await;
    away.ceiling(&owner, 20, 0..2).await;
    let alone = async |at: usize| {
        let info = away.endpoint(at).space_info(space).await.unwrap();
        info.only_inviter
    };
    assert!(alone(0).await && !alone(1).await);
    away.disconnect(0).await;
    member
        .call::<ops::RoleCreate>(&role("unheard", "send"))
        .await;
    until(async || {
        let read = RoleRequest {
            space,
            role: "unheard".into(),
        };
        let read = member.call::<ops::RoleGet>(&read).await;
        matches!(read.reply, Reply::Completed { .. })
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_secs(25)).await;
    let client = away.connect(0).await;
    let held = async || {
        let shown = owner.call::<ops::SpaceGet>(&SpaceRequest { space }).await;
        api::completed(shown).agents_held
    };
    until(async || held().await.is_some()).await;
    let why = held().await.unwrap();
    for said in [
        "nobody can let this device in again",
        "`rtk space recover`",
        "a second member `invite`",
    ] {
        assert!(why.contains(said), "{why}");
    }
    client.close().await;
    member.close().await;
    owner.close().await;
    away.f.close().await;
}

async fn keep_little() -> Away {
    let mut f = Fixture::with_members(3).await;
    let owner = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let request = serde_json::from_value(serde_json::json!({
        "name":"handover","template":"template.team","confidentiality":"sealed",
        "discoverability":"private","required_capabilities":[],"keep_little":true
    }))
    .unwrap();
    f.space = api::completed(owner.call::<ops::SpaceCreate>(&request).await).space;
    support::admit(&f.members[0], &f.members[1], &f.members[0], f.space).await;
    owner.close().await;
    Away { f }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keep_little_answer_before_acknowledging_after_a_minute() {
    let away = keep_little().await;
    let question = away.send(away.compose("which day?").await).await;
    away.reads(1, question).await;
    tokio::time::sleep(std::time::Duration::from_secs(70)).await;
    let mut answer = away.compose("Thursday").await;
    answer.reply_to = Some(question);
    let sent = away.endpoint(1).send(answer).await.unwrap();
    away.reads(0, away.accepted(1, sent).await).await;
    away.endpoint(1).acknowledge(question).await.unwrap();
    until(async || away.status(0, question).await == Some(HistoryStatus::Burned)).await;
    away.f.close().await;
}

/// PRD §8.3, §4.3. The admission survives the old one-minute ceiling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keep_little_member_away_during_admission_goes_on() {
    let away = keep_little().await;
    away.leave().await;
    let (host, third) = (&away.f.members[0], &away.f.members[2]);
    support::admit(host, third, host, away.f.space).await;
    tokio::time::sleep(std::time::Duration::from_secs(70)).await;
    let after = away.send(away.compose("after").await).await;
    let client = away.come_back().await;
    away.reads(1, after).await;
    let info = away.endpoint(1).space_info(away.f.space).await.unwrap();
    assert_eq!(info.state, rtk_sdk::SpaceState::Active);
    client.close().await;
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

/// PRD §4.5, §8.6: the sender replaced its device key after it sent, so the burned header and the
/// burn's own signature are under different keys, neither of which the space may take for a
/// forgery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burn_after_the_senders_key_rotation_contradicts_nothing() {
    let away = Away::new().await;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    // One message the member holds, one it never gets.
    let held = away.send(away.compose("read before").await).await;
    away.reads(1, held).await;
    away.leave().await;
    let gone = away.send(away.compose("under the old key").await).await;
    let old_request = away.endpoint(0).request_burn(held).await.unwrap();
    let old = away.endpoint(0).device_key();
    let device = away.f.members[0].device();
    let proposal = identity::proposed(
        owner
            .call::<ops::DeviceRotate>(&DeviceRequest { device })
            .await,
        Outcome::CeremonyRequired,
    );
    let confirmation =
        identity::confirmation(&owner, away.endpoint(0), &away.f.devices[0], proposal).await;
    owner
        .call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmation),
            proposal,
        })
        .await;
    assert_ne!(away.endpoint(0).device_key(), old);
    let client = away.f.members[0].sequencer().await.unwrap();
    let request = away.endpoint(0).request_burn(gone).await.unwrap();
    client.burn(request).await.unwrap();
    // Signed before the rotation. When the broker still takes it, the member judges it by the key
    // of then.
    let taken = client.burn(old_request).await.is_ok();
    away.returns_past(gone).await;
    if taken {
        until(async || away.status(1, held).await == Some(HistoryStatus::Burned)).await;
    }
    owner.close().await;
    away.f.close().await;
}

/// PRD §8.5: a role that somebody was given changes nothing about burning what is said afterwards,
/// for members that are there and for one that was away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_sent_after_a_role_change_still_burns() {
    let away = Away::of_three().await;
    let space = away.f.space;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    let holder = away.f.members[2].principal();
    moderate(&owner, &[], space, "moderator", holder, None).await;
    until(async || away.endpoint(1).role_records(space).await.unwrap().len() == 1).await;
    away.leave().await;
    let gone = away.send(away.compose("said after it").await).await;
    away.reads(2, gone).await;
    let request = away.endpoint(0).request_burn(gone).await.unwrap();
    let client = away.f.members[0].sequencer().await.unwrap();
    client.burn(request).await.unwrap();
    until(async || away.status(2, gone).await == Some(HistoryStatus::Burned)).await;
    away.returns_past(gone).await;
    owner.close().await;
    away.f.close().await;
}

/// PRD §8.3, §8.6: a ceiling burn names the sequencer's policy generation, which a change of rights
/// raises and the sealed policy's does not follow. Here the three numbers all differ.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ceiling_between_two_role_changes_still_burns() {
    let away = Away::of_three().await;
    let space = away.f.space;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    let holder = |member: usize| away.f.members[member].principal();
    moderate(&owner, &[], space, "moderator", holder(2), None).await;
    let sealed = away.ceiling(&owner, 60, 0..3).await;
    let earlier = away
        .send(away.compose("before the second role").await)
        .await;
    let in_force = away.sent_under(earlier).await;
    assert!(sealed < in_force, "{sealed:?} {in_force:?}");
    moderate(&owner, &[], space, "helper", holder(1), None).await;
    let gone = loop {
        let sent = away.send(away.compose("after it").await).await;
        if away.sent_under(sent).await > in_force {
            break sent;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    for member in 1..3 {
        away.reads(member, gone).await;
    }
    // The independent source is the broker's ordered policy notice. Its
    // rights-only change must preserve the one-minute ceiling.
    use rtk_store::PrimaryStore;
    let store =
        rtk_store::SqlitePrimaryStore::open(away.f.dirs[0].path().join("broker/primary.db"))
            .unwrap();
    let rows = store
        .read_space_from(space, earlier.seq, 128)
        .await
        .unwrap();
    let published = rows
        .iter()
        .filter(|row| row.seq < gone.seq)
        .rev()
        .find_map(|row| {
            let rtk_broker::wire::LogRecord::Notice(record) =
                rtk_broker::wire::LogRecord::decode(&row.ciphertext).unwrap()
            else {
                return None;
            };
            match record.notice {
                rtk_broker::wire::Notice::Policy(policy) => Some(policy.generation),
                _ => None,
            }
        })
        .expect("the helper role was published before the message");
    assert!(published > in_force);
    assert_eq!(away.expires_everywhere(gone).await, published);
    owner.close().await;
    away.f.close().await;
}

/// PRD §8.3: the ceiling a newcomer saw before it joined burns what it reads afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ceiling_from_before_a_member_joined_burns_there_too() {
    let away = Away::new().await;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    away.ceiling(&owner, 60, 0..2).await;
    // The newcomer only learns the latest projection, not the generation
    // under which the administrator originally published the envelope.
    let before = away.send(away.compose("before promotion").await).await;
    let original = away.sent_under(before).await;
    moderate(
        &owner,
        &[],
        away.f.space,
        "moderator",
        away.f.members[1].principal(),
        None,
    )
    .await;
    until(async || {
        let probe = away.send(away.compose("after promotion").await).await;
        away.sent_under(probe).await > original
    })
    .await;
    away.admit_third().await;
    let gone = away.send(away.compose("for the newcomer too").await).await;
    away.reads(2, gone).await;
    away.expires_everywhere(gone).await;
    owner.close().await;
    away.f.close().await;
}

/// PRD §8.5, §12.2: who may burn is judged at the time of the burn. A moderator whose role ran
/// out before the member returned burned with every right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burn_under_a_right_that_ran_out_since_contradicts_nothing() {
    let away = Away::of_three().await;
    let space = away.f.space;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let expires = now.saturating_add(DurationMs::from_secs(60));
    let moderator = api::Api::start(away.f.dirs[2].path(), away.f.members[2].clone()).await;
    let holder = away.f.members[2].principal();
    let others = [&moderator];
    moderate(&owner, &others, space, "moderator", holder, Some(expires)).await;
    until(async || away.endpoint(1).role_records(space).await.unwrap().len() == 1).await;
    away.leave().await;
    let gone = away.send(away.compose("against the rules").await).await;
    away.reads(2, gone).await;
    let request = away.endpoint(2).request_burn(gone).await.unwrap();
    let client = away.f.members[2].sequencer().await.unwrap();
    let asked = std::time::Instant::now();
    if let Err(error) = client.burn(request).await {
        let info = away.endpoint(2).space_info(space).await.unwrap();
        panic!(
            "{error:?} after {:?}: gone {gone:?} is {:?}, cursor {:?}, {:?}, connection {:?}",
            asked.elapsed(),
            away.status(2, gone).await,
            info.cursor,
            info.state,
            *client.status().borrow(),
        );
    }
    while rtk_env::Clock::now(&rtk_env::SystemClock) <= expires {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    away.returns_past(gone).await;
    owner.close().await;
    moderator.close().await;
    away.f.close().await;
}

/// PRD §8.5: the daemon reads the burn feed before its spaces catch up. A burn by somebody who got
/// the right meanwhile is judged once the member has applied what gave it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burn_under_a_right_given_meanwhile_contradicts_nothing() {
    let away = Away::of_three().await;
    let space = away.f.space;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    let moderator = api::Api::start(away.f.dirs[2].path(), away.f.members[2].clone()).await;
    let held = away.send(away.compose("everybody read this").await).await;
    away.reads(1, held).await;
    away.reads(2, held).await;
    let own = away.send(away.compose("and this").await).await;
    away.reads(1, own).await;
    away.leave().await;
    moderate(
        &owner,
        &[&moderator],
        space,
        "moderator",
        away.f.members[2].principal(),
        None,
    )
    .await;
    let request = away.endpoint(2).request_burn(held).await.unwrap();
    let client = away.f.members[2].sequencer().await.unwrap();
    client.burn(request).await.unwrap();
    // Its author burned the other one, which nothing has to wait for.
    let request = away.endpoint(0).request_burn(own).await.unwrap();
    let client = away.f.members[0].sequencer().await.unwrap();
    client.burn(request).await.unwrap();
    let after = away.send(away.compose("after").await).await;

    // As the daemon does: the feed first, then the cursors.
    let client = away.connect_only(1).await;
    client.refresh_authority().await.unwrap();
    assert_eq!(
        away.endpoint(1).space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    // Hidden at once and deleted when the log gets there, whoever burned it.
    for message in [own, held] {
        assert!(away.endpoint(1).body(message).await.is_err());
        assert_ne!(away.status(1, message).await, Some(HistoryStatus::Burned));
    }
    client.flush();
    away.reads(1, after).await;
    until(async || away.status(1, own).await == Some(HistoryStatus::Burned)).await;
    until(async || away.status(1, held).await == Some(HistoryStatus::Burned)).await;
    client.refresh_authority().await.unwrap();
    assert_eq!(
        away.endpoint(1).space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    client.close().await;
    owner.close().await;
    moderator.close().await;
    away.f.close().await;
}

/// Give `holder` the right to burn, and wait until `others` know.
async fn moderate(
    owner: &api::Api,
    others: &[&api::Api],
    space: rtk_types::SpaceId,
    role: &str,
    holder: rtk_types::PrincipalId,
    expires: Option<rtk_types::Timestamp>,
) {
    owner
        .call::<ops::RoleCreate>(&RoleWriteRequest {
            space,
            role: role.into(),
            if_generation: rtk_types::Generation(0),
            rights: vec![rtk_policy::Right::new("burn").unwrap()],
            constraints: Vec::new(),
            holders: vec![holder],
            parents: Vec::new(),
            expires,
            reason: "to keep order".into(),
            stop: Vec::new(),
        })
        .await;
    let role = RoleRequest {
        space,
        role: role.into(),
    };
    for api in std::iter::once(&owner).chain(others) {
        until(async || {
            matches!(
                api.call::<ops::RoleGet>(&role).await.reply,
                Reply::Completed { .. }
            )
        })
        .await;
    }
}

/// PRD §8.5: a very long absence. The member is back within seconds and its session holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "3,000 burned positions take minutes to make; run by name"]
async fn three_thousand_burned_positions_hold_nothing_up() {
    let away = Away::new().await;
    away.leave().await;
    let client = away.f.members[0].sequencer().await.unwrap();
    let live = away.send(away.compose("still there").await).await;
    let mut last = None;
    for index in 0..3_000 {
        let mut compose = away.compose(&format!("brief {index}")).await;
        compose.burn = Some(rtk_proto::HeaderBurnClass {
            triggers: BurnClass::new([BurnTrigger::AfterDuration {
                after: DurationMs::from_secs(1),
            }]),
            hide_until_floor: false,
        });
        last = Some(away.endpoint(0).send(compose).await.unwrap());
    }
    let last = last.unwrap();
    client
        .wait_accepted(last, std::time::Duration::from_secs(1_800))
        .await
        .unwrap();
    let last = away.endpoint(0).sent_ref(last).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1_800), async {
        while away.status(0, last).await != Some(HistoryStatus::Burned) {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    })
    .await
    .unwrap();
    let after = away.send(away.compose("after").await).await;
    let started = std::time::Instant::now();
    let back = away.come_back().await;
    tokio::time::timeout(std::time::Duration::from_secs(300), async {
        while away.endpoint(1).body(after).await.is_err() {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("everything after 3,000 burned positions");
    println!("3,000 burned positions: back after {:?}", started.elapsed());
    away.reads(1, live).await;
    assert_eq!(away.status(1, last).await, Some(HistoryStatus::Burned));
    assert!(matches!(
        *back.status().borrow(),
        rtk_sdk::ClientStatus::Connected { .. }
    ));
    back.close().await;
    away.f.close().await;
}

#[derive(serde::Serialize)]
struct LeaveBody {
    principal: rtk_types::PrincipalId,
    devices: std::collections::BTreeSet<rtk_types::DeviceId>,
}
const STOP: &str = "rtk-sdk.andon/2";
const LEAVE: &str = "rtk-sdk.leave-request";
impl Away {
    async fn control(&self, member: usize, name: &str, body: Vec<u8>) -> Compose {
        let info = self
            .endpoint(member)
            .space_info(self.f.space)
            .await
            .unwrap();
        let name = name.into();
        let payload = Payload::Control(rtk_proto::ControlPayload::Domain { name, body });
        Compose::new(self.f.space, info.main_thread, payload)
    }
    /// The third member's modified client sends a control whose content the broker drops after `kept`.
    /// Its own device holds it for void. An honest client sends no such thing.
    async fn short_lived(&self, name: &str, body: Vec<u8>, kept: DurationMs) -> MessageRef {
        let kept = RetentionClass::new(DurationMs::ZERO, Some(kept)).unwrap();
        let mut honest = self.control(2, name, body.clone()).await;
        honest.retention = Some(kept);
        let refused = self.endpoint(2).send(honest).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::PolicyDenied);
        let under = (kept, rtk_proto::HeaderBurnClass::default());
        let compose = self.control(2, name, body).await;
        let sent = self.endpoint(2).send_under(compose, under);
        let sent = sent.await.unwrap();
        let client = self.f.members[2].sequencer().await.unwrap();
        let void = client.wait_accepted(sent, WAIT).await.unwrap_err();
        assert_eq!(void.outcome(), Outcome::HeaderMismatch);
        self.last_of(2).await
    }
    /// What `member` sent last, void or not.
    async fn last_of(&self, member: usize) -> MessageRef {
        let history = self.endpoint(member).history(self.f.space).await.unwrap();
        let sender = self.f.members[member].principal();
        let own = history.iter().filter(|entry| entry.sender == sender);
        own.map(|entry| entry.message)
            .max_by_key(|of| of.seq)
            .unwrap()
    }
    /// The daemon of `member` loses its connection.
    async fn stopped(&self, member: usize) {
        let client = self.f.members[member].sequencer().await.unwrap();
        client.stop().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    /// The broker dropped the content of `message` by its ceiling: the second member, who is online,
    /// holds the proof of that for this very message.
    async fn dropped(&self, message: MessageRef) {
        self.reaches(1, message.seq).await;
        until(async || {
            let proofs = self.endpoint(1).message_tombstones(message).await.unwrap();
            proofs.iter().any(|proof| {
                let burned = &proof.statement;
                burned.seq == message.seq
                    && matches!(
                        burned.burn_authorization,
                        rtk_proto::BurnAuthorization::Ceiling { .. }
                    )
            })
        })
        .await;
    }
    /// The ceiling in the header of `message`, as the broker's store holds it.
    async fn ceiling_named_by(&self, message: MessageRef) -> Option<DurationMs> {
        use rtk_broker::wire::LogRecord;
        use rtk_store::PrimaryStore;
        let path = self.f.dirs[0].path().join("broker/primary.db");
        let store = rtk_store::SqlitePrimaryStore::open(path).unwrap();
        let items = store.read_space_from(message.space, message.seq, 1).await;
        let item = items.unwrap().remove(0);
        assert_eq!(item.seq, message.seq);
        let LogRecord::Message(sent) = LogRecord::decode(&item.ciphertext).unwrap() else {
            panic!("the broker holds no message at {:?}", message.seq)
        };
        sent.header.statement.retention_class.ceiling()
    }
    async fn reaches(&self, member: usize, seq: rtk_types::Seq) {
        until(async || {
            let info = self.endpoint(member).space_info(self.f.space).await;
            info.unwrap().cursor >= seq
        })
        .await;
    }
}

/// PRD §8.3: the broker drops a control's content when the ceiling in its header is over. The third
/// member may stop agents, and stops them for a millisecond while everybody is there, and then for a
/// second while the owner is away. Everybody sees by the header that it stops nobody. The owner lacks
/// nothing by it, its agents go on, and it removes that member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_that_is_gone_before_it_is_read_holds_nobody() {
    let away = Away::of_three().await;
    let space = away.f.space;
    let write = rtk_sdk::RoleWrite {
        role: "stopper".into(),
        expected: rtk_types::Generation(0),
        rights: [rtk_policy::Right::new("andon").unwrap()].into(),
        constraints: Default::default(),
        holders: [away.f.members[2].principal()].into(),
        parents: Vec::new(),
        expires: None,
        reason: "may stop agents".into(),
        stop: Default::default(),
    };
    let role = away
        .endpoint(0)
        .write_role(space, write, rtk_sdk::RoleMutation::Create);
    let client = away.f.members[0].sequencer().await.unwrap();
    client
        .wait_accepted(role.await.unwrap(), WAIT)
        .await
        .unwrap();
    for member in 1..3 {
        until(async || {
            let role = away.endpoint(member).role_record(space, "stopper".into());
            role.await.is_ok()
        })
        .await;
    }
    let stop = (
        rtk_sdk::AndonScope::Space,
        rtk_proto::AndonControl::StopExecution,
        true,
    );
    let stop = rtk_codec::to_vec(&stop).unwrap();
    let at_once = DurationMs::from_millis(1);
    let first = away.short_lived(STOP, stop.clone(), at_once).await;
    away.reaches(0, first.seq).await;
    away.dropped(first).await;
    away.stopped(0).await;
    let second = away.short_lived(STOP, stop, DurationMs::from_secs(1)).await;
    away.dropped(second).await;
    let back = away.connect(0).await;
    for member in 0..2 {
        away.reaches(member, second.seq).await;
        let endpoint = away.endpoint(member);
        let info = endpoint.space_info(space).await.unwrap();
        assert!(!info.agents_held, "member {member}");
        assert!(endpoint.andons(space).await.unwrap().is_empty());
        let sure = endpoint.state_confirmation(space).await.unwrap();
        assert_eq!(sure, StateConfirmation::Confirmed, "member {member}");
    }
    let device = away.endpoint(2).device();
    let removal = away.endpoint(0).remove_device(space, device).await;
    back.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
    back.close().await;
    away.f.close().await;
}

/// PRD §4.6, §8.3: a request to leave that is gone after a second takes nobody out. Otherwise those who
/// read it would remove the member, and the owner, who was away, would take their commit for one that
/// nobody had the right to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_to_leave_that_is_gone_before_it_is_read_removes_nobody() {
    let away = Away::of_three().await;
    let space = away.f.space;
    away.stopped(0).await;
    let leave = LeaveBody {
        principal: away.f.members[2].principal(),
        devices: [away.endpoint(2).device()].into(),
    };
    let leave = rtk_codec::to_vec(&leave).unwrap();
    let asked = away
        .short_lived(LEAVE, leave, DurationMs::from_secs(1))
        .await;
    away.dropped(asked).await;
    let back = away.connect(0).await;
    away.reaches(0, asked.seq).await;
    // Whoever may remove a member that asked to leave does so within that time.
    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    for member in 0..2 {
        let info = away.endpoint(member).space_info(space).await.unwrap();
        assert_eq!(info.state, rtk_sdk::SpaceState::Active, "member {member}");
        assert_eq!(info.members.len(), 3, "member {member}");
        assert!(!info.agents_held, "member {member}");
    }
    back.close().await;
    away.f.close().await;
}

/// PRD §8.6: whoever holds `burn`, as the owner does, cannot burn a request to leave, nor the
/// certificate of a key that grants are signed with. Whoever had not read it would miss it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_burns_a_request_to_leave_or_a_certificate() {
    let away = Away::new().await;
    let client = away.f.members[0].sequencer().await.unwrap();
    for name in [LEAVE, "rtk-sdk.capability-issuer/1"] {
        // Its header says what it is, whatever it contains.
        let compose = away.control(0, name, vec![0]).await;
        let sent = away.endpoint(0).send(compose).await.unwrap();
        let void = client.wait_accepted(sent, WAIT).await;
        void.map(drop).unwrap_err();
        let sent = away.last_of(0).await;
        let request = away.endpoint(0).request_burn(sent).await.unwrap();
        let refused = client.burn(request).await.map(drop).unwrap_err();
        assert_eq!(refused.outcome(), Outcome::PolicyDenied, "{name}");
    }
    away.f.close().await;
}

/// PRD §8.3: the space's ceiling is absolute from its creation on. Here nobody changes the space's rules
/// afterwards. The others obey a stop that names no ceiling, and the broker drops its content at the
/// space's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ceiling_a_space_was_made_with_ends_a_control_that_names_none() {
    let mut away = Away::of_three().await;
    let (owner, template) = (&away.f.members[0], rtk_policy::SpaceTemplate::Team);
    let template = rtk_policy::TemplateDocument::builtin(template);
    let mut policy = template.policy.clone();
    policy.andon_pre_wired = true;
    let ceiling = DurationMs::from_secs(20);
    let options = rtk_sdk::space_management::CreationOptions {
        default_burn: None,
        name: "brief".into(),
        confidentiality: policy.confidentiality,
        discoverability: policy.discoverability,
        policy: Some(policy),
        retention: RetentionClass::new(DurationMs::ZERO, Some(ceiling)),
        group: Default::default(),
        witness_k: None,
        kt_max_staleness: None,
        verified_within: None,
    };
    let made = owner
        .endpoint()
        .create_named_space(template, rtk_sdk::SpaceKind::Group, options);
    let space = made.await.unwrap();
    owner.publish_space(space).await.unwrap();
    for member in 1..3 {
        support::admit(owner, &away.f.members[member], owner, space).await;
    }
    away.f.space = space;
    let joined = away.endpoint(0).space_info(space).await.unwrap().cursor;
    away.reaches(1, joined).await;
    let (scope, stop) = (
        rtk_sdk::AndonScope::Space,
        rtk_proto::AndonControl::StopExecution,
    );
    let sent = away.endpoint(1).andon(space, scope, stop, true).await;
    let sent = away.accepted(1, sent.unwrap()).await;
    for member in [0, 2] {
        away.reaches(member, sent.seq).await;
        let held = away.endpoint(member).andons(space).await.unwrap();
        assert!(held[0].1.stop_execution, "member {member}");
    }
    let generation = away.sent_under(sent).await;
    assert_eq!(
        generation,
        rtk_types::Generation(1),
        "nobody changed the rules"
    );
    away.dropped(sent).await;
    away.f.close().await;
}

/// The same after the ceiling was lowered, for what was sent before that and for what is sent after it.
/// Neither names a ceiling itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lowered_ceiling_ends_controls_that_name_none() {
    use rtk_proto::DerivativeValue::{Allow, WithinSpace};
    let away = Away::of_three().await;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    let decides = async |value| {
        let endpoint = away.endpoint(2);
        let sent = endpoint.publish_derivative_consent(away.f.space, value);
        away.accepted(2, sent.await.unwrap()).await
    };
    away.ceiling(&owner, 3600, 0..3).await;
    let before = decides(Allow).await;
    away.ceiling(&owner, 20, 0..3).await;
    let after = decides(WithinSpace).await;
    for message in [before, after] {
        assert_eq!(away.ceiling_named_by(message).await, None);
    }
    for message in [before, after] {
        away.dropped(message).await;
    }
    owner.close().await;
    away.f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn existing_messages_take_a_time_trigger_only_after_an_explicit_confirmation() {
    let away = Away::new().await;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    let space = away.f.space;
    let message = away.send(away.compose("already here").await).await;
    away.reads(1, message).await;
    let mut edit = EnvelopeRequest {
        existing_messages: None,
        space,
        if_generation: away
            .endpoint(0)
            .space_info(space)
            .await
            .unwrap()
            .policy_generation,
        retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(7))).unwrap(),
        allowed_triggers: vec![BurnTriggerKind::AfterDuration],
        default_burn: Some(BurnTrigger::AfterDuration {
            after: DurationMs::from_secs(1),
        }),
        compact_tombstones: false,
        force_mls_update: true,
        reporting: true,
        auditor: None,
    };
    let first = api::completed(owner.call::<ops::SpacePolicySetEnvelope>(&edit).await);
    edit.if_generation = first.generation;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    away.reads(1, message).await;
    let mut json = serde_json::to_value(&edit).unwrap();
    json["existing_messages"] = "preview".into();
    let preview = owner
        .call::<ops::SpacePolicySetEnvelope>(&serde_json::from_value(json.clone()).unwrap())
        .await;
    assert!(format!("{:?}", preview.reply).contains("cannot be undone"));
    away.reads(1, message).await;
    json["existing_messages"] = "confirm-irreversible".into();
    let changed = api::completed(
        owner
            .call::<ops::SpacePolicySetEnvelope>(&serde_json::from_value(json).unwrap())
            .await,
    );
    away.burned(message).await;
    until(async || away.status(1, message).await == Some(HistoryStatus::Burned)).await;
    for member in 0..2 {
        let info = away.endpoint(member).space_info(space).await.unwrap();
        assert_eq!(info.policy_generation, changed.generation);
        assert_eq!(info.state, rtk_sdk::SpaceState::Active);
        assert!(
            !away
                .endpoint(member)
                .message_tombstones(message)
                .await
                .unwrap()
                .is_empty()
        );
    }
    owner.close().await;
    away.f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_member_sees_each_retention_change_and_the_current_agreement() {
    let away = Away::new().await;
    let owner = api::Api::start(away.f.dirs[0].path(), away.f.members[0].clone()).await;
    let member = api::Api::start(away.f.dirs[1].path(), away.f.members[1].clone()).await;
    let space = away.f.space;
    away.ceiling(&owner, 3600, 0..2).await;
    away.ceiling(&owner, 7200, 0..2).await;
    let view = api::completed(member.call::<ops::SpaceGet>(&SpaceRequest { space }).await);
    let view = serde_json::to_value(view).unwrap();
    assert_eq!(
        view["retention"],
        serde_json::to_value(
            RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_hours(2))).unwrap()
        )
        .unwrap()
    );
    assert!(view.get("auditor").unwrap().is_null());
    assert_eq!(view["default_burn"], serde_json::json!([]));
    let changes = view["retention_changes"].as_array().unwrap();
    assert_eq!(changes.len(), 2);
    assert!(changes[0].as_str().unwrap().contains("3600000"));
    assert!(changes[1].as_str().unwrap().contains("7200000"));
    member.close().await;
    owner.close().await;
    away.f.close().await;
}
