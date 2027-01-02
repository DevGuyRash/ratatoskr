//! The shared mirror-bridge world: a real in-process broker, three humans, one bridge member and
//! an HTTPS platform fake. Alice owns the space and attaches the bridge; Bob has opted in to it.
#![allow(dead_code)]
pub use super::deployment::OffsetClock;
use super::{deployment, enrollment, platform, sdk};
use platform::{FakeTransport, HttpsFake};
use rtk_bridges::{
    Platform,
    attach::{self, AttachPlan},
    bridge::{Adoption, Bridge, Provision},
    platform::{Milestone, Milestones, Stage},
    registration::{Local, Registration},
    store::BridgeStore,
};
use rtk_bridges::{
    identity::{Account, render},
    principal,
};
use rtk_env::Clock as _;
use rtk_proto::{
    BridgeMode, BridgeTarget, ConsentAction, ConsentDecision, ConsentRule, ConsentScope,
    ConsentSubject, DerivativePolicy, DerivativeValue, PrincipalKind,
};
use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision, Proposal, Signed};
use rtk_sdk::{BridgeCandidate, BrokerClient};
use rtk_testkit::TestCa;
use rtk_types::Outcome;
use rtk_types::{
    DurationMs, KeyCustody, MessageRef, RegistrationId, SecretHandleId, SpaceId, Timestamp,
};
use rtk_webhooks::workers::{WorkerLimits, Workers};
use std::{collections::BTreeSet, sync::Arc};

/// `member` is asked about everybody who wants to reach them or to have them in a space.
pub async fn is_asked(member: &sdk::Member, pki: &sdk::Pki) {
    let ask = |action| {
        let until = pki.now().saturating_add(DurationMs::from_days(29));
        ConsentRule::new(
            ConsentSubject::Anyone,
            action,
            ConsentDecision::Ask,
            None,
            ConsentScope::Global,
            Some(until),
            false,
            None,
            None,
        )
        .unwrap()
    };
    let rules = [ConsentAction::Contact, ConsentAction::Admission].map(ask);
    let kept = [ConsentAction::Dispatch, ConsentAction::Wake];
    member.narrow_consent(pki, rules.into(), &kept).await;
}
/// `host` invites `member` into `count` ordinary groups. How many of these wait for their answer; the
/// others found too many waiting.
pub async fn group_invitations_held(
    host: &sdk::Member,
    member: &sdk::Member,
    pki: &sdk::Pki,
    count: usize,
) -> usize {
    let mut held = 0;
    for _ in 0..count {
        let team = pki.template(rtk_policy::SpaceTemplate::Team);
        let space = host.endpoint.create_space(team, rtk_sdk::SpaceKind::Group);
        let space = space.await.unwrap();
        let invitation = host
            .endpoint
            .invite_before_publishing(space, member.principal)
            .await
            .unwrap();
        match member.endpoint.consider_invitation(invitation).await {
            Ok(rtk_sdk::JoinDecision::Held { .. }) => held += 1,
            Err(error) => assert_eq!(rtk_types::HasOutcome::outcome(&error), Outcome::Overloaded),
            Ok(other) => panic!("{other:?}"),
        }
    }
    held
}

pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
pub const OPERATOR: &str = "Acme Bridges";
pub const BOB_HANDLE: &str = "bob@test.example";
pub const CAROL_HANDLE: &str = "carol@test.example";

pub fn milestones() -> Milestones {
    let mut milestones = Milestones::default();
    for stage in [Stage::NotifyEgress, Stage::IngestMirror] {
        for platform in Platform::ORDER {
            milestones
                .record(Milestone {
                    platform,
                    stage,
                    test_record: "test fixture: public-interface conformance".into(),
                    at: Timestamp::from_millis(0),
                })
                .unwrap();
        }
    }
    milestones
}
pub fn workers() -> Workers {
    Workers::new(WorkerLimits {
        total: 8,
        per_sink: 1,
        per_registrant: 2,
        max_sinks: 8,
        // More than any test posts: how many fit in a minute depends on the machine.
        requests_per_minute: 1_000,
        breaker_failures: 2,
        breaker_cooldown: DurationMs::from_secs(10),
    })
    .unwrap()
}
pub fn opt_in() -> ConsentRule {
    opt_in_for(Platform::Slack)
}
/// The rule an author's own manifest carries to opt in to `platform`'s bridge by this operator.
pub fn opt_in_for(platform: Platform) -> ConsentRule {
    opt_in_by(platform, OPERATOR)
}
/// The same, where `operator` operates it.
pub fn opt_in_by(platform: Platform, operator: &str) -> ConsentRule {
    ConsentRule::new(
        ConsentSubject::ViaBridge,
        ConsentAction::Derivatives,
        ConsentDecision::Allow,
        None,
        ConsentScope::Global,
        Some(Timestamp::from_millis(
            rtk_env::SystemClock.now().as_millis() + DurationMs::from_days(20).as_millis(),
        )),
        false,
        Some(BridgeTarget::Platform {
            platform: platform.name().into(),
            operator: operator.into(),
        }),
        None,
    )
    .unwrap()
}

/// The member's confirmation that the space now includes `added`, as the human sees it.
pub async fn acknowledge_growth(
    member: &sdk::Member,
    space: SpaceId,
    added: rtk_types::PrincipalId,
) {
    sdk::eventually(&member.endpoint, || async {
        member
            .endpoint
            .membership_changes(space)
            .await
            .is_ok_and(|changes| {
                changes
                    .added
                    .iter()
                    .any(|certificate| certificate.principal == added)
            })
    })
    .await;
    acknowledge_pending(member, space).await;
}
/// The member's confirmation that the space is as it now is, when their endpoint asks for one
/// before it will send (PRD §4.3).
pub async fn acknowledge_pending(member: &sdk::Member, space: SpaceId) {
    let changes = member.endpoint.membership_changes(space).await.unwrap();
    let Some(proposal) = changes.proposal else {
        return;
    };
    let key = rtk_crypto::KeyStore::signing_key(&*member.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal: proposal.id,
            class: rtk_proto::CeremonyClass::DestinationGrowth,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rtk_proto::rendered_digest(&proposal, &changes.rendered).unwrap(),
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    member
        .endpoint
        .acknowledge_membership(space, Some(confirmation))
        .await
        .unwrap();
}

/// Let the reader see the sequenced declaration before reviewing it (§4.3).
pub async fn catch_up(member: &sdk::Member, space: SpaceId, publisher: &sdk::Member) {
    let through = publisher
        .endpoint
        .space_position(space)
        .await
        .unwrap()
        .cursor;
    sdk::eventually(&member.endpoint, || async {
        member.endpoint.space_position(space).await.unwrap().cursor >= through
    })
    .await;
}

/// Review exactly the destinations this member was shown, separately from any
/// opt-in. Return the wording so the caller can check the offer.
pub async fn review_destinations(member: &sdk::Member, space: SpaceId) -> String {
    let proposal = member
        .endpoint
        .propose_egress_acknowledgment(space)
        .await
        .unwrap();
    let shown = member.endpoint.proposal(proposal).await.unwrap();
    let key = rtk_crypto::KeyStore::signing_key(&*member.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let decision = Signed::sign(
        CeremonyConfirmation {
            proposal,
            class: shown.proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: shown.digest,
            channel: CeremonyChannel::SeparateDevice,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    member
        .endpoint
        .approve_with_ceremony(proposal, decision)
        .await
        .unwrap();
    shown.text
}

/// The world before anything is attached: the broker, four members, the space Alice owns and
/// grants `bridge:attach` in, and the bridge as a member endpoint with its platform fake.
pub struct Base {
    pub world: deployment::Deployment,
    pub alice: sdk::Member,
    pub bob: sdk::Member,
    pub carol: sdk::Member,
    pub member: sdk::Member,
    pub a: Arc<BrokerClient>,
    pub b: Arc<BrokerClient>,
    pub c: Arc<BrokerClient>,
    pub m: Arc<BrokerClient>,
    pub space: SpaceId,
    /// The bridge's own ledger space, where its post requests and attempts are journaled.
    pub carrier: SpaceId,
    pub platform: Platform,
    pub fake: HttpsFake,
    transport_ca: TestCa,
    /// The org's log, as a broker serves it, and who certified that server.
    #[allow(dead_code)]
    pub log: HttpsFake,
    #[allow(dead_code)]
    pub log_ca: TestCa,
    pub bridge: Arc<Bridge<FakeTransport>>,
    pub store: BridgeStore,
    pub pair_sessions: rtk_bridges::bridge::PairSessions,
    pub _dir: tempfile::TempDir,
}
/// Serves the members fresh feeds until it is dropped.
pub struct Fresh(tokio::task::JoinHandle<()>);
impl Drop for Fresh {
    fn drop(&mut self) {
        self.0.abort();
    }
}
impl Base {
    #[allow(clippy::too_many_arguments)]
    fn open_bridge(
        platform: Platform,
        member: &sdk::Member,
        m: &Arc<BrokerClient>,
        carrier: SpaceId,
        store: &BridgeStore,
        transport: FakeTransport,
        clock: Arc<dyn rtk_env::Clock>,
        pair_sessions: &rtk_bridges::bridge::PairSessions,
    ) -> Arc<Bridge<FakeTransport>> {
        // The workspace or mailbox the credential serves, and the conversation it mirrors.
        let (namespace, target) = match platform {
            Platform::Email => ("bridge@example.test", "human@example.test"),
            _ => ("team", "channel"),
        };
        Arc::new(
            Bridge::new(
                member.endpoint.clone(),
                m.clone(),
                store.clone(),
                carrier,
                Provision {
                    platform,
                    local: Local {
                        credential: SecretHandleId::from_bytes([8; 16]),
                        namespace: namespace.into(),
                        target: target.into(),
                    },
                    private_repository: false,
                },
                transport,
                workers(),
                clock,
                Arc::new(rtk_crypto::SigningKey::generate(
                    &mut rtk_crypto::SeededRng::from_u64(77),
                    rtk_crypto::KeyClass::Device,
                )),
                milestones(),
            )
            .with_pair_sessions(pair_sessions.clone()),
        )
    }

    pub fn restart_bridge(&mut self) {
        let pki = &self.world.pki;
        self.store = BridgeStore::new(
            rtk_store::EndpointStore::open(self._dir.path().join("bridge-role/bridge.db")).unwrap(),
            pki.pool.clone(),
        );
        self.bridge = Self::open_bridge(
            self.platform,
            &self.member,
            &self.m,
            self.carrier,
            &self.store,
            FakeTransport::new(
                &self.transport_ca,
                &self.fake,
                pki,
                self.member.endpoint.clone(),
            ),
            pki.clock.clone(),
            &self.pair_sessions,
        );
    }

    /// Where the bridge reads the log.
    #[allow(dead_code)]
    pub fn log(&self) -> rtk_sdk::KtSource {
        let (port, clock) = (self.log.port, self.world.pki.clock.clone());
        rtk_sdk::KtSource {
            network: sdk::loopback_network(&self.log_ca, clock, &[port]),
            broker: self.log.origin(),
        }
    }
    /// The bridge reads what the log says of the members, as its service does every few seconds.
    #[allow(dead_code)]
    pub async fn bridge_reads_the_log(&self) {
        let bridge = &self.member.endpoint;
        bridge
            .keep_member_lookups(&self.log(), &[self.space])
            .await
            .unwrap();
    }
    /// The bridge learns how far the log has grown, as its daemon does every minute when it reads the
    /// bridge's own entry.
    #[allow(dead_code)]
    pub async fn bridge_watches_the_log(&self) {
        let (bridge, own) = (&self.member.endpoint, self.member.principal);
        bridge.refresh_principal_kt(&self.log(), own).await.unwrap();
    }
    /// A human who joins `space` only now and can read nothing said there before. Alice confirms
    /// that the audience grew.
    #[allow(dead_code)]
    pub async fn late_member(&self, space: SpaceId) -> (sdk::Member, Arc<BrokerClient>) {
        let late = self.joins_late(space, 9205, &[]).await;
        acknowledge_pending(&self.alice, space).await;
        late
    }
    /// The same, with nothing confirmed yet: what the others send waits. The newcomer's own manifest
    /// opts in to this world's bridge. `others` are members beside the world's own.
    #[allow(dead_code)]
    pub async fn joins_late(
        &self,
        space: SpaceId,
        seed: u64,
        others: &[&sdk::Member],
    ) -> (sdk::Member, Arc<BrokerClient>) {
        self.admits_late(&self.alice, space, seed, others).await
    }
    /// The same, admitted by `host`, one of this world's humans: the only one with nothing to
    /// confirm.
    #[allow(dead_code)]
    pub async fn admits_late(
        &self,
        host: &sdk::Member,
        space: SpaceId,
        seed: u64,
        others: &[&sdk::Member],
    ) -> (sdk::Member, Arc<BrokerClient>) {
        let late = self.enrolls_late(seed).await;
        let client = self.admits(host, space, &late, others).await;
        (late, client)
    }
    /// A human of the org whom nobody here has met yet.
    #[allow(dead_code)]
    pub async fn enrolls_late(&self, seed: u64) -> sdk::Member {
        let late = enrollment::enroll_with(
            &self.world.pki,
            seed,
            PrincipalKind::Human,
            KeyCustody::PrincipalHeld,
            vec![opt_in_for(self.platform)],
        )
        .await;
        self.world.register(&late).await;
        late
    }
    /// An agent whom Alice admits. It may approve, as every member of this space may.
    #[allow(dead_code)]
    pub async fn admits_agent(&self, seed: u64) -> (sdk::Member, Arc<BrokerClient>) {
        let agent = self
            .world
            .member(seed, PrincipalKind::Agent, KeyCustody::PrincipalHeld)
            .await;
        let client = self.admits(&self.alice, self.space, &agent, &[]).await;
        for human in [&self.alice, &self.bob, &self.carol] {
            acknowledge_pending(human, self.space).await;
        }
        (agent, client)
    }
    pub async fn admits(
        &self,
        host: &sdk::Member,
        space: SpaceId,
        late: &sdk::Member,
        others: &[&sdk::Member],
    ) -> Arc<BrokerClient> {
        for member in [&self.alice, &self.bob, &self.carol, &self.member]
            .iter()
            .chain(others)
        {
            sdk::introduce(member, late).await;
        }
        let client = self.world.client(late).await;
        // It reads nothing before this, and so never learns that it was admitted.
        client.flush();
        self.world
            .join(host, self.client_of(host), late, space)
            .await;
        client
    }
    /// Whether `member` may approve from now on, as Alice decides it.
    #[allow(dead_code)]
    pub async fn may_approve(&self, member: &sdk::Member, may: bool) {
        self.grant(member, |rights| {
            let right = rtk_policy::Right::new("approval:sign").unwrap();
            if may {
                rights.insert(right);
            } else {
                rights.remove(&right);
            }
        })
        .await;
    }
}
/// `author` seals `text` in `space` in the format of a bridge to `platform`, as something that a
/// platform user said.
#[allow(dead_code)]
pub async fn seals_as_bridge(
    author: &sdk::Member,
    client: &BrokerClient,
    space: SpaceId,
    platform: Platform,
    text: &str,
) -> MessageRef {
    acknowledge_pending(author, space).await;
    let content = serde_json::json!({
        "account": {"platform": platform.name(), "workspace": "W1", "user": "42"},
        "text": text,
        "trust": "BridgeAsserted",
    });
    let info = author.endpoint.space_info(space).await.unwrap();
    let payload = rtk_proto::ExternalPayload {
        source: format!("{}/W1", platform.name()),
        event_id: text.into(),
        received_at: author.endpoint.now(),
        content: serde_json::to_vec(&content).unwrap(),
    };
    let sent = author
        .endpoint
        .send(rtk_sdk::Compose::new(
            space,
            info.main_thread,
            rtk_proto::Payload::External(payload),
        ))
        .await
        .unwrap();
    client.wait_accepted(sent, sdk::WAIT).await.unwrap();
    author.endpoint.sent_ref(sent).await.unwrap()
}
/// What a reader is told of [`seals_as_bridge`] when the bridge vouches for it, and otherwise.
#[allow(dead_code)]
pub fn bridges_word(platform: Platform) -> String {
    format!(
        "asserted by its bridge: \"42\" on \"{}/W1\"",
        platform.name()
    )
}
#[allow(dead_code)]
pub const MEMBERS_WORD: &str = "asserted by the member that brought it in, not by its author";

/// Wait until `reader` is told `expected` of who vouches for the external message that says `text`.
#[allow(dead_code)]
pub async fn vouched_as(reader: &sdk::Member, space: SpaceId, text: &str, expected: &str) {
    let mut told = None;
    // A daemon's worker says it again in one of its rounds.
    for _ in 0..600 {
        for row in reader.endpoint.history(space).await.unwrap() {
            let Ok(view) = reader.endpoint.bridge_message(row.message).await else {
                continue;
            };
            let rtk_proto::Payload::External(payload) = view.payload else {
                continue;
            };
            let read = reader
                .endpoint
                .external(row.message, view.facts.author, view.facts.at, payload)
                .await
                .unwrap();
            if String::from_utf8_lossy(&read.body).contains(text) {
                told = Some(read.statement());
            }
        }
        if told.as_deref() == Some(expected) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("{text:?} is told as {told:?}, not {expected:?}");
}
/// What the space approves for an attachment: how many of its humans must approve, how many
/// messages the attachment may carry and for how many hours.
#[derive(Clone)]
pub struct Terms {
    pub threshold: usize,
    pub reach_bound: u64,
    pub hours: u64,
    /// Relay-sealed: Alice's armored certificate and the KT identifier of the key her live
    /// mail-encryption binding names.
    pub relay: Option<(String, Vec<u8>)>,
}
impl Default for Terms {
    fn default() -> Self {
        Self {
            threshold: 1,
            reach_bound: attach::DEFAULT_REACH,
            hours: 4,
            relay: None,
        }
    }
}
pub struct Scenario {
    pub base: Base,
    pub id: RegistrationId,
    pub attacher: Registration,
    pub attacher_store: BridgeStore,
    pub _dirs: Vec<tempfile::TempDir>,
}
impl std::ops::Deref for Scenario {
    type Target = Base;
    fn deref(&self) -> &Base {
        &self.base
    }
}
impl Base {
    /// The mirrored space as the bridge's operator names it: Alice made it.
    pub fn served(&self) -> rtk_bridges::service::Served {
        rtk_bridges::service::Served {
            id: self.space,
            creator: self.alice.principal,
        }
    }
    /// The client that carries one of the three humans' messages to the broker.
    pub fn client_of(&self, member: &sdk::Member) -> &Arc<BrokerClient> {
        [
            (&self.alice, &self.a),
            (&self.bob, &self.b),
            (&self.carol, &self.c),
        ]
        .into_iter()
        .find(|(human, _)| human.principal == member.principal)
        .map(|(_, client)| client)
        .expect("one of the world's humans")
    }
    /// Time passes for every endpoint, the broker and the bridge alike, and every member reads the
    /// broker's authority feeds afresh, as its running daemon would.
    pub async fn pass_time(&self, clock: &OffsetClock, by: DurationMs) {
        clock.advance(by);
        for client in self.clients() {
            // The broker may end a session that got too old, and the next one takes a moment.
            let deadline = tokio::time::Instant::now() + sdk::WAIT;
            while let Err(error) = client.refresh_authority().await {
                let late = tokio::time::Instant::now() >= deadline;
                assert!(!late, "the broker's feeds were not read: {error}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
    fn clients(&self) -> [Arc<BrokerClient>; 4] {
        [&self.a, &self.b, &self.c, &self.m].map(Arc::clone)
    }
    /// Keep every member's authority fresh for as long as the returned guard lives. A journey on a
    /// busy machine takes longer than the five minutes a feed is good for (PRD §3.9).
    #[allow(dead_code)]
    pub fn stay_fresh(&self) -> Fresh {
        let clients = self.clients();
        Fresh(tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_mins(1)).await;
                for client in &clients {
                    // One that is closing or cut off reads none, and costs the others nothing.
                    let _ = client.refresh_authority().await;
                }
            }
        }))
    }
    /// A change of the space's policy, published and held by every member.
    pub async fn change_policy(&self, change: rtk_sdk::space_management::PolicyChange) {
        self.change_policy_at(change, &[&self.bob, &self.carol])
            .await;
    }
    async fn change_policy_at(
        &self,
        change: rtk_sdk::space_management::PolicyChange,
        peers: &[&sdk::Member],
    ) {
        let info = self.alice.endpoint.space_info(self.space).await.unwrap();
        let (outbox, generation) = self
            .alice
            .endpoint
            .change_space_policy(self.space, info.policy_generation, change)
            .await
            .unwrap();
        self.a.wait_accepted(outbox, sdk::WAIT).await.unwrap();
        self.alice
            .endpoint
            .publish_managed_policy(&self.a, self.space)
            .await
            .unwrap();
        for peer in peers {
            sdk::eventually(&peer.endpoint, || async {
                peer.endpoint
                    .space_info(self.space)
                    .await
                    .is_ok_and(|info| info.policy_generation >= generation)
            })
            .await;
        }
    }
    /// Alice changes the rights `member` holds in the space, published and held by every human.
    pub async fn grant(
        &self,
        member: &sdk::Member,
        change: impl FnOnce(&mut BTreeSet<rtk_policy::Right>),
    ) {
        let mut rights = self
            .alice
            .endpoint
            .authority_view(self.space, member.principal)
            .await
            .unwrap()
            .rights;
        change(&mut rights);
        let granted = self
            .alice
            .endpoint
            .publish_authority(
                self.space,
                member.principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(rights.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        self.a.wait_accepted(granted, sdk::WAIT).await.unwrap();
        self.alice
            .endpoint
            .publish_managed_policy(&self.a, self.space)
            .await
            .unwrap();
        for peer in [&self.alice, &self.bob, &self.carol] {
            sdk::eventually(&peer.endpoint, || async {
                peer.endpoint
                    .authority_view(self.space, member.principal)
                    .await
                    .is_ok_and(|view| view.rights == rights)
            })
            .await;
        }
        // The server's word for it comes after the message, and it refuses what is sent before that.
        for client in [&self.a, &self.b, &self.c] {
            client.read_through(self.space, sdk::WAIT).await.unwrap();
        }
    }
    /// Alice admits one more human, whom everyone knows and has accepted: a new epoch.
    pub async fn admits_another(&self) -> (sdk::Member, Arc<BrokerClient>) {
        let (member, client) = self.late_member(self.space).await;
        for human in [&self.bob, &self.carol] {
            acknowledge_growth(human, self.space, member.principal).await;
        }
        (member, client)
    }
    /// Bob's endpoint states another history of the space than everyone holds, which contradicts it
    /// (PRD §7.7).
    pub async fn contradicts(&self) {
        #[derive(serde::Serialize)]
        struct Anchor {
            epoch: u64,
            digest: [u8; 32],
            missed: Missed,
        }
        /// He missed nothing, so it is not his own ignorance that speaks.
        #[derive(Default, serde::Serialize)]
        struct Missed {
            named: BTreeSet<rtk_types::Seq>,
            more: bool,
        }
        let info = self.bob.endpoint.space_info(self.space).await.unwrap();
        let body = rtk_codec::to_vec(&Anchor {
            epoch: info.epoch,
            digest: [0; 32],
            missed: Missed::default(),
        })
        .unwrap();
        let mut compose = rtk_sdk::Compose::new(
            self.space,
            info.main_thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.state-anchor/1".into(),
                body,
            }),
        );
        compose.audience = rtk_proto::Audience::Principals(info.members);
        self.bob.endpoint.send(compose).await.unwrap();
        self.b.flush();
    }
    /// The space now requires `threshold` distinct approvers (PRD §6.9).
    pub async fn set_threshold(&self, threshold: usize) {
        self.set_threshold_at(threshold, &[&self.bob, &self.carol])
            .await;
    }
    /// The same, held by `peers`.
    pub async fn set_threshold_at(&self, threshold: usize, peers: &[&sdk::Member]) {
        let change = rtk_sdk::space_management::PolicyChange {
            approval_threshold: Some(threshold),
            ..Default::default()
        };
        self.change_policy_at(change, peers).await;
    }
    /// What Alice asks to attach: this world's bridge on its platform, for `hours`.
    pub fn plan(&self, registration: RegistrationId, hours: u64) -> AttachPlan {
        AttachPlan {
            registration,
            space: self.space,
            bridge: self.member.principal,
            platform: self.platform,
            mode: BridgeMode::Mirror,
            operator: OPERATOR.into(),
            infrastructure: "Acme Cloud".into(),
            stance: self.platform.outbound_kind().default_stance(),
            reach_bound: attach::DEFAULT_REACH,
            expires: self
                .world
                .pki
                .now()
                .saturating_add(DurationMs::from_hours(hours)),
            relay_certificate: None,
        }
    }
    /// Alice asks the space to approve `plan`, as the daemon does: the request reaches every member.
    pub async fn ask(&self, plan: &AttachPlan) -> rtk_sdk::BridgeAttachment {
        let attachment = plan
            .attachment(self.alice.principal, self.alice.device)
            .unwrap();
        let request = self
            .alice
            .endpoint
            .bridge_attach_request(plan.space, &attachment)
            .await
            .unwrap();
        let ask = self.alice.endpoint.request_approval(request).await.unwrap();
        self.a.wait_accepted(ask, sdk::WAIT).await.unwrap();
        attachment
    }
    /// One approver's endpoint renders the typed operation and holds it for their human.
    pub async fn propose(
        &self,
        approver: &sdk::Member,
        attachment: &rtk_sdk::BridgeAttachment,
    ) -> (rtk_types::ProposalId, rtk_sdk::RenderedProposal) {
        // The same typed arguments the ask carries. An approver finds the ask itself in their list
        // (rtk-sdk tests/bridge_approval.rs, rtkd-core tests/bridge_platforms.rs).
        let request = approver
            .endpoint
            .bridge_attach_request(self.space, attachment)
            .await
            .unwrap();
        let expiry = approver
            .endpoint
            .now()
            .saturating_add(DurationMs::from_mins(10));
        let rtk_sdk::SdkError::CeremonyRequired(proposal) = approver
            .endpoint
            .approve(request, rtk_proto::ApprovalDecision::Approve, expiry)
            .await
            .unwrap_err()
        else {
            panic!("an attachment is a human decision");
        };
        let rendered = approver.endpoint.proposal(proposal).await.unwrap();
        (proposal, rendered)
    }
    /// The approver's human confirms what was rendered, on `channel`, and the signed approval is
    /// sequenced. Returns the approval's message.
    pub async fn confirm(
        &self,
        approver: &sdk::Member,
        proposal: rtk_types::ProposalId,
        rendered: &rtk_sdk::RenderedProposal,
        channel: CeremonyChannel,
    ) -> Result<MessageRef, rtk_sdk::SdkError> {
        // A member who has not yet sent since the space grew confirms its membership first.
        acknowledge_pending(approver, self.space).await;
        approver
            .endpoint
            .verify_client_release(
                sdk::release::reviewed(3),
                sdk::release::update(3, approver.endpoint.now(), &[1, 2]),
                0,
            )
            .await
            .unwrap();
        let confirmed = approver
            .endpoint
            .confirm_proposal(
                rendered.proposal.clone(),
                CeremonyDecision::Confirm,
                channel,
            )
            .await?;
        let sent = approver
            .endpoint
            .approve_with_ceremony(proposal, confirmed)
            .await?;
        self.client_of(approver)
            .wait_accepted(sent, sdk::WAIT)
            .await
            .unwrap();
        Ok(approver.endpoint.sent_ref(sent).await.unwrap())
    }
    /// One approver decides, in a ceremony on a separated device. Returns what the ceremony
    /// showed and the approval's message.
    pub async fn decide(
        &self,
        approver: &sdk::Member,
        attachment: &rtk_sdk::BridgeAttachment,
    ) -> (String, MessageRef) {
        let (proposal, rendered) = self.propose(approver, attachment).await;
        let message = self
            .confirm(
                approver,
                proposal,
                &rendered,
                CeremonyChannel::SeparateDevice,
            )
            .await
            .unwrap();
        (rendered.text, message)
    }
    /// The approvals reach Alice's endpoint, which judges them at the commit point.
    pub async fn approved(&self, plan: &AttachPlan) {
        sdk::eventually(&self.alice.endpoint, || async {
            attach::approval(&self.alice.endpoint, plan).await.is_ok()
        })
        .await;
    }
    /// The space approves `plan` the way its approvers give approval.
    pub async fn approve_attachment(&self, plan: &AttachPlan, approvers: &[&sdk::Member]) {
        let attachment = self.ask(plan).await;
        for approver in approvers {
            self.decide(approver, &attachment).await;
        }
        self.approved(plan).await;
    }
    pub async fn build(clock: Arc<dyn rtk_env::Clock>) -> Box<Self> {
        Self::build_for(clock, Platform::Slack).await
    }
    /// The world for a bridge serving `platform`.
    pub async fn build_for(clock: Arc<dyn rtk_env::Clock>, platform: Platform) -> Box<Self> {
        Self::build_as(clock, platform, PrincipalKind::Human).await
    }
    /// The same, where Alice is a principal of `kind`.
    pub async fn build_as(
        clock: Arc<dyn rtk_env::Clock>,
        platform: Platform,
        kind: PrincipalKind,
    ) -> Box<Self> {
        let world = deployment::Deployment::start_on(clock.clone()).await;
        let pki = &world.pki;
        let alice = {
            let member = enrollment::enroll_with(
                pki,
                9201,
                kind,
                KeyCustody::PrincipalHeld,
                // Agent enrollment cannot stand in for a controller-signed bridge opt-in.
                if kind == PrincipalKind::Agent {
                    Vec::new()
                } else {
                    vec![opt_in_for(platform)]
                },
            )
            .await;
            world.register(&member).await;
            member
        };
        let mut bob = {
            let member = enrollment::enroll_with(
                pki,
                9202,
                PrincipalKind::Human,
                KeyCustody::PrincipalHeld,
                vec![opt_in_for(platform)],
            )
            .await;
            world.register(&member).await;
            member
        };
        let mut carol = world
            .member(9203, PrincipalKind::Human, KeyCustody::PrincipalHeld)
            .await;
        // Bob and Carol have a name, and the log says so in their own entries.
        for (member, handle) in [(&mut bob, BOB_HANDLE), (&mut carol, CAROL_HANDLE)] {
            let device = member
                .endpoint
                .identity()
                .await
                .unwrap()
                .certificate
                .statement;
            let active = rtk_kt::HandleStatus::Active;
            member.facts.kt.push(pki.kt_named(device, handle, active));
        }
        let member = world
            .member(
                9204,
                PrincipalKind::Service,
                KeyCustody::OperatedBy(OPERATOR.parse().unwrap()),
            )
            .await;
        // Nobody has met the bridge: whoever attaches it introduces it, as they have to anywhere.
        for (x, y) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
            sdk::introduce(x, y).await;
        }
        let a = world.client(&alice).await;
        let b = world.client(&bob).await;
        let c = world.client(&carol).await;
        let m = world.client(&member).await;
        // A telephone joins calls, which exist only where every member holds them (PRD §23.4).
        let required = (platform == Platform::Voice).then(|| "call.sframe".parse().unwrap());
        let space = alice
            .endpoint
            .create_named_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
                rtk_sdk::space_management::CreationOptions {
                    name: "team".into(),
                    policy: None,
                    confidentiality: rtk_types::Confidentiality::Sealed,
                    discoverability: rtk_types::Discoverability::Private,
                    default_burn: None,
                    retention: None,
                    group: rtk_mls::GroupPolicy {
                        required: required.into_iter().collect(),
                        history: rtk_mls::HistoryPolicy::None,
                        ..Default::default()
                    },
                    witness_k: None,
                    kt_max_staleness: None,
                    verified_within: None,
                },
            )
            .await
            .unwrap();
        world.publish(&alice, &a, space).await;
        for (client, joiner) in [(&b, &bob), (&c, &carol)] {
            client.flush();
            world.join(&alice, &a, joiner, space).await;
        }
        // The bridge's own ledger space carries its post requests and attempts.
        let carrier = member
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        world.publish(&member, &m, carrier).await;
        let transport_ca = TestCa::new();
        let fake = HttpsFake::start(&transport_ca).await;
        let log_ca = TestCa::new();
        let answers = pki.kt_answers();
        let log = HttpsFake::with(
            &log_ca,
            Arc::new(move |seen, _| answers(&seen.path, &seen.body)),
        )
        .await;
        let bridge_dir = tempfile::tempdir().unwrap();
        let role = bridge_dir.path().join("bridge-role");
        std::fs::create_dir(&role).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&role, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let store = BridgeStore::new(
            rtk_store::EndpointStore::open(role.join("bridge.db")).unwrap(),
            pki.pool.clone(),
        );
        let pair_sessions = rtk_bridges::bridge::PairSessions::default();
        let bridge = Self::open_bridge(
            platform,
            &member,
            &m,
            carrier,
            &store,
            FakeTransport::new(&transport_ca, &fake, pki, member.endpoint.clone()),
            clock,
            &pair_sessions,
        );
        // Attaching is a floor right the template does not hand out; the policy issuer grants it.
        let mut rights = alice
            .endpoint
            .authority_view(space, alice.principal)
            .await
            .unwrap()
            .rights;
        rights.insert(rtk_policy::Right::new("bridge:attach").unwrap());
        let granted = alice
            .endpoint
            .publish_authority(
                space,
                alice.principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(rights),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        a.wait_accepted(granted, sdk::WAIT).await.unwrap();
        alice
            .endpoint
            .publish_managed_policy(&a, space)
            .await
            .unwrap();
        let generation = alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation;
        for peer in [&bob, &carol] {
            sdk::eventually(&peer.endpoint, || async {
                peer.endpoint
                    .space_info(space)
                    .await
                    .is_ok_and(|info| info.policy_generation == generation)
            })
            .await;
        }
        Box::new(Self {
            world,
            alice,
            bob,
            carol,
            member,
            a,
            b,
            c,
            m,
            space,
            carrier,
            platform,
            fake,
            transport_ca,
            log,
            log_ca,
            bridge,
            store,
            pair_sessions,
            _dir: bridge_dir,
        })
    }
}
impl Scenario {
    /// Alice (owner) attaches the bridge; Bob has opted in; Carol has not.
    pub async fn new() -> Box<Self> {
        Self::with_clock(Arc::new(rtk_env::SystemClock)).await
    }
    /// As [`Self::new`], with the clock the bridge itself reads.
    ///
    /// The world is large and so are the futures that build it; both live on the heap so a
    /// test thread's stack holds neither.
    pub async fn with_clock(clock: Arc<dyn rtk_env::Clock>) -> Box<Self> {
        Self::on(clock, Platform::Slack).await
    }
    /// As [`Self::with_clock`], for a bridge serving `platform`.
    pub async fn on(clock: Arc<dyn rtk_env::Clock>, platform: Platform) -> Box<Self> {
        Self::with_terms(clock, platform, Terms::default()).await
    }
    /// As [`Self::on`], with the terms the space approved.
    pub async fn with_terms(
        clock: Arc<dyn rtk_env::Clock>,
        platform: Platform,
        terms: Terms,
    ) -> Box<Self> {
        let s = Box::pin(Self::build(clock, platform, terms)).await;
        Box::pin(s.admitted()).await;
        s
    }
    /// The attachment declared and the bridge invited, with nothing yet done on the bridge's
    /// side: a bridge process's own rounds take it from here.
    pub async fn invited(clock: Arc<dyn rtk_env::Clock>) -> Box<Self> {
        Box::pin(Self::build(clock, Platform::Slack, Terms::default())).await
    }
    async fn build(clock: Arc<dyn rtk_env::Clock>, platform: Platform, terms: Terms) -> Box<Self> {
        let mut base = Box::pin(Base::build_for(clock, platform)).await;
        if let Some((_, key)) = &terms.relay {
            // Alice's identity authority publishes her mail-encryption binding; her endpoint and
            // the bridge's read it from KT.
            let pki = &base.world.pki;
            let certificate = base
                .alice
                .endpoint
                .identity()
                .await
                .unwrap()
                .certificate
                .statement;
            let next = base.alice.facts.kt.last().unwrap().lookup.head.size + 1;
            let proof = pki.kt_with_attributes(
                certificate,
                vec![rtk_kt::KtAttribute::ExternalKeyRole(
                    rtk_kt::ExternalKeyRoleBinding {
                        key_fingerprint: key.clone(),
                        role: rtk_proto::BindingRole::MailEncryption.kt_name().into(),
                        kt_position: next,
                        valid_from: pki.now(),
                        expires_at: Some(pki.now().saturating_add(DurationMs::from_days(1))),
                        revoked_at: None,
                        compromised_since: None,
                    },
                )],
            );
            base.alice.facts.kt.push(proof);
            for endpoint in [&base.alice.endpoint, &base.member.endpoint] {
                endpoint
                    .record_principal(base.alice.facts.clone())
                    .await
                    .unwrap();
            }
        }
        if terms.threshold > 1 {
            base.set_threshold(terms.threshold).await;
        }
        let (pki, alice, a) = (&base.world.pki, &base.alice, &base.a);
        let attacher_dir = tempfile::tempdir().unwrap();
        let attacher_store = BridgeStore::new(
            rtk_store::EndpointStore::open(attacher_dir.path().join("attacher.db")).unwrap(),
            pki.pool.clone(),
        );
        let id = RegistrationId::from_bytes([31; 16]);
        let plan = AttachPlan {
            reach_bound: terms.reach_bound,
            mode: if terms.relay.is_some() {
                BridgeMode::RelaySealed
            } else {
                BridgeMode::Mirror
            },
            relay_certificate: terms
                .relay
                .as_ref()
                .map(|(certificate, _)| certificate.clone()),
            ..base.plan(id, terms.hours)
        };
        // The space approves the attachment before anything is declared: as many of its humans as
        // its policy names each decide, in a ceremony on a separated device. Alice is attaching,
        // so her own approval would not count (PRD §6.9, §17.6).
        let approvers = [&base.bob, &base.carol];
        base.approve_attachment(&plan, &approvers[..terms.threshold])
            .await;
        let attacher = attach::begin(
            &alice.endpoint,
            a,
            attacher_store.clone(),
            &milestones(),
            &plan,
            None,
            pki.now(),
        )
        .await
        .unwrap();
        // The invitation and the bridge's consent cross the broker; the bridge is not yet a
        // member and the operator names the space it serves.
        attach::invite(&alice.endpoint, a, None, &attacher)
            .await
            .unwrap();
        Box::new(Self {
            base: *base,
            id,
            attacher,
            attacher_store,
            _dirs: vec![attacher_dir],
        })
    }
    /// The bridge reads the declaration from the space and takes the attachment.
    /// The remaining steps of admission, driven by hand: the bridge answers, the attacher
    /// admits, the bridge joins, the humans acknowledge the growth, the attachment is announced.
    pub async fn admitted(&self) {
        let (space, id) = (self.space, self.id);
        assert_eq!(
            self.bridge
                .serve_handoffs(&self.served())
                .await
                .unwrap()
                .answered,
            [id]
        );
        assert_eq!(
            attach::admit_offers(
                &self.alice.endpoint,
                &self.a,
                None,
                &self.attacher_store,
                space
            )
            .await
            .unwrap(),
            [id]
        );
        assert!(
            self.bridge
                .serve_handoffs(&self.served())
                .await
                .unwrap()
                .joined
        );
        self.settled().await;
    }
    /// The humans acknowledge the growth and the attachment is announced.
    pub async fn settled(&self) {
        // The pre-send rule: each human confirms, on a separate device, that what they send
        // now also reaches a bridge operated by a third party (PRD §4.3, §20.1).
        for human in [&self.bob, &self.carol] {
            acknowledge_growth(human, self.space, self.member.principal).await;
        }
        // The bridge declared its platform in the join offer. Alice must review
        // that destination before publishing, even though she made the Add.
        // The attachment itself is a second change, reviewed after adoption.
        let shown = review_destinations(&self.alice, self.space).await;
        assert!(shown.contains("bridge-opt-in"), "{shown}");
        rtk_testkit::logged();
        if let Err(error) = attach::publish(&self.alice.endpoint, &self.a, &self.attacher).await {
            for row in rtk_testkit::logged()
                .iter()
                .rev()
                .filter(|row| {
                    row["step"] == "outbox" || row["level"] == "warn" || row["level"] == "error"
                })
                .take(40)
            {
                eprintln!("{row}");
            }
            panic!(
                "attachment publication failed with {error:?}, client {:?}",
                self.a.status().borrow()
            );
        }
    }
    pub fn bridge_carrier(&self) -> SpaceId {
        self.carrier
    }
    pub async fn adopted(&self) -> Registration {
        if let Ok(held) = self.bridge.registration(self.id).await {
            return held;
        }
        let verdicts = std::sync::Mutex::new(Vec::new());
        let member = &self.member;
        sdk::eventually(&member.endpoint, || async {
            let found = self.bridge.adopt().await.unwrap();
            let mut all = verdicts.lock().unwrap();
            all.extend(found);
            !all.is_empty()
        })
        .await;
        let verdicts = verdicts.into_inner().unwrap();
        assert_eq!(verdicts, [Adoption::Adopted(self.id)]);
        for human in [&self.alice, &self.bob, &self.carol] {
            catch_up(human, self.space, &self.member).await;
            let shown = review_destinations(human, self.space).await;
            assert!(shown.contains("bridge-opt-in"), "{shown}");
        }
        self.bridge.registration(self.id).await.unwrap()
    }
    pub fn candidate(&self) -> BridgeCandidate {
        BridgeCandidate {
            registration: self.id,
            platform: self.platform.name().into(),
            operator: OPERATOR.into(),
        }
    }
    /// The author's endpoint publishes the projection that carries their bridge opt-in (the
    /// daemon's bridge worker does this on every pass), and the bridge holds it.
    pub async fn opts_in(&self, author: &sdk::Member, client: &BrokerClient) {
        self.sync(author, client).await;
        let (who, id) = (author.principal, self.id);
        sdk::eventually(&self.member.endpoint, || async {
            self.member
                .endpoint
                .consent_projections(self.space, [who].into())
                .await
                .is_ok_and(|projections| {
                    projections
                        .fresh(
                            who,
                            self.space,
                            self.world.pki.now(),
                            rtk_types::defaults::CONSENT_FRESHNESS,
                        )
                        .is_some_and(|p| p.bridge_attachments.contains(&id))
                })
        })
        .await;
    }
    /// One pass of the author's consent synchronization, accepted by the broker.
    pub async fn sync(&self, author: &sdk::Member, client: &BrokerClient) -> bool {
        match author
            .endpoint
            .sync_bridge_consent(self.space, vec![self.candidate()])
            .await
            .unwrap()
        {
            Some(outbox) => {
                client.wait_accepted(outbox, sdk::WAIT).await.unwrap();
                true
            }
            None => false,
        }
    }
    /// The author withdraws every bridge opt-in from their manifest: a monotone narrowing that
    /// turns each into a denial of the same bridge.
    pub async fn withdraw_opt_ins(&self, author: &sdk::Member) {
        let held = author
            .endpoint
            .consent_manifest(author.principal)
            .await
            .unwrap()
            .unwrap()
            .statement;
        let denied = |rule: &ConsentRule| {
            ConsentRule::new(
                rule.subject().clone(),
                rule.action(),
                ConsentDecision::Deny,
                rule.ceiling(),
                rule.scope(),
                rule.expiry(),
                false,
                rule.bridge().cloned(),
                None,
            )
            .unwrap()
        };
        let narrowed = rtk_proto::ConsentManifest {
            version: held.version + 1,
            base_version: Some(held.version),
            rules: held
                .rules
                .iter()
                .map(|rule| {
                    if rule.bridge().is_some() {
                        denied(rule)
                    } else {
                        rule.clone()
                    }
                })
                .collect(),
            ..held
        };
        author.endpoint.narrow_consent(narrowed).await.unwrap();
    }
    pub async fn bob_opts_in(&self) {
        self.opts_in(&self.bob, &self.b).await;
    }
}

impl Base {
    pub async fn says(&self, who: &sdk::Member, client: &BrokerClient, text: &str) -> MessageRef {
        let info = who.endpoint.space_info(self.space).await.unwrap();
        self.says_in(info.main_thread, who, client, text).await
    }
    pub async fn says_in(
        &self,
        thread: rtk_types::ThreadId,
        who: &sdk::Member,
        client: &BrokerClient,
        text: &str,
    ) -> MessageRef {
        let info = who.endpoint.space_info(self.space).await.unwrap();
        let mut compose = rtk_sdk::Compose::new(
            self.space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.derivative_policy = DerivativePolicy {
            cross_post: DerivativeValue::Allow,
            bridge_platforms: BTreeSet::from([self.platform.name().to_owned()]),
            ..Default::default()
        };
        let id = who.endpoint.send(compose).await.unwrap();
        client.wait_accepted(id, sdk::WAIT).await.unwrap();
        let reference = who.endpoint.sent_ref(id).await.unwrap();
        if info.members.contains(&self.member.principal) {
            sdk::eventually(&self.member.endpoint, || async {
                self.member.endpoint.message_facts(reference).await.is_ok()
            })
            .await;
        }
        reference
    }
    pub fn texts(&self) -> Vec<String> {
        self.fake
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.path == "/api/chat.postMessage")
            .map(|seen| {
                let json: serde_json::Value = serde_json::from_slice(&seen.body).unwrap();
                json["text"].as_str().unwrap().to_owned()
            })
            .collect()
    }
}

/// Verifies exactly the Slack request signature the fixture's `slack_headers` produce.
pub struct ProviderMac;
impl rtk_webhooks::signing::MacAdapter for ProviderMac {
    async fn sign_webhook(
        &self,
        _: SecretHandleId,
        _: &str,
        _: &str,
        _: &[u8],
    ) -> rtk_webhooks::Result<[u8; 32]> {
        Err(rtk_webhooks::Error::new(
            rtk_types::Outcome::CapabilityAbsent,
            "verification only",
        ))
    }
    async fn verify(
        &self,
        _: SecretHandleId,
        input: rtk_webhooks::signing::MacInput<'_>,
        tag: &[u8],
    ) -> rtk_webhooks::Result<bool> {
        Ok(rtk_crypto::verify_hmac_sha256(&[9; 32], &input.signed_bytes()?, tag).is_ok())
    }
}
pub fn slack_headers(body: &[u8], now: Timestamp) -> http::HeaderMap {
    let ts = (now.as_millis() / 1000).to_string();
    let bytes = [format!("v0:{ts}:").as_bytes(), body].concat();
    let mut headers = http::HeaderMap::new();
    headers.insert("x-slack-request-timestamp", ts.parse().unwrap());
    headers.insert(
        "x-slack-signature",
        format!(
            "v0={}",
            data_encoding::HEXLOWER.encode(&rtk_crypto::hmac_sha256(&[9; 32], &bytes))
        )
        .parse()
        .unwrap(),
    );
    headers
}
/// The attachment source of a platform whose files are never reachable.
pub struct NoFiles;
impl rtk_bridges::ingest::AttachmentSource for NoFiles {
    async fn fetch(
        &self,
        _: &rtk_bridges::ingest::IncomingFile,
    ) -> rtk_bridges::Result<zeroize::Zeroizing<Vec<u8>>> {
        Err(rtk_types::Outcome::NotFound.into())
    }
}

impl Base {
    /// A Slack message event for the mirrored channel, authenticated as the platform signs it.
    pub async fn slack_event(
        &self,
        event_id: &str,
        user: &str,
        channel: &str,
        ts: &str,
        text: &str,
    ) -> rtk_bridges::ingest::VerifiedEvent {
        self.slack_delivery(
            event_id,
            serde_json::json!({"user": user, "channel": channel, "ts": ts, "text": text}),
        )
        .await
    }
    pub async fn slack_delivery(
        &self,
        event_id: &str,
        event: serde_json::Value,
    ) -> rtk_bridges::ingest::VerifiedEvent {
        let body = serde_json::to_vec(&serde_json::json!({
            "event_id": event_id,
            "team_id": "team",
            "event": event,
        }))
        .unwrap();
        let now = self.world.pki.now();
        rtk_bridges::ingest::Verifier::Slack {
            signing_secret: SecretHandleId::from_bytes([21; 16]),
        }
        .verify(
            "slack/team",
            &slack_headers(&body, now),
            zeroize::Zeroizing::new(body.clone()),
            now,
            &ProviderMac,
            &self.world.pki.pool,
        )
        .await
        .unwrap()
    }
    /// As [`Self::bridged_messages`], once alice holds at least `count`.
    pub async fn bridged_messages_count(&self, count: usize) -> Vec<serde_json::Value> {
        until(&self.alice.endpoint, || async {
            let held = self.bridged_messages().await;
            (held.len() >= count).then_some(held)
        })
        .await
    }
    /// What alice holds of the platform-originated messages, as the JSON the bridge sealed.
    pub async fn bridged_messages(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        for row in self.alice.endpoint.history(self.space).await.unwrap() {
            if row.kind != rtk_types::Kind::External {
                continue;
            }
            let Ok(view) = self.alice.endpoint.bridge_message(row.message).await else {
                continue;
            };
            if let rtk_proto::Payload::External(external) = view.payload {
                out.push(serde_json::from_slice(&external.content).unwrap());
            }
        }
        out
    }
}

/// Wait until `step` yields a value, retrying as the endpoint's state changes.
pub async fn until<T, F, Fut>(endpoint: &rtk_sdk::Endpoint, mut step: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let slot = std::sync::Mutex::new(None);
    sdk::eventually(endpoint, || {
        let attempt = step();
        let slot = &slot;
        async move {
            let value = attempt.await;
            let found = value.is_some();
            if found {
                *slot.lock().unwrap() = value;
            }
            found
        }
    })
    .await;
    slot.into_inner().unwrap().unwrap()
}

impl Base {
    /// A Slack button press (an interaction payload), signed as the platform signs it.
    pub async fn slack_button(
        &self,
        user: &str,
        action: &str,
        value: &str,
    ) -> rtk_bridges::ingest::VerifiedEvent {
        let payload = serde_json::json!({
            "type": "block_actions",
            "team": {"id": "team"},
            "user": {"id": user},
            "channel": {"id": "channel"},
            "actions": [{"action_id": action, "value": value}],
        });
        let body: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("payload", &payload.to_string())
            .finish();
        let now = self.world.pki.now();
        rtk_bridges::ingest::Verifier::Slack {
            signing_secret: SecretHandleId::from_bytes([21; 16]),
        }
        .verify(
            "slack/team",
            &slack_headers(body.as_bytes(), now),
            zeroize::Zeroizing::new(body.clone().into_bytes()),
            now,
            &ProviderMac,
            &self.world.pki.pool,
        )
        .await
        .unwrap()
    }
    /// A Slack slash command from `user` in the mirrored channel, signed as the platform signs it.
    pub async fn slack_command(
        &self,
        user: &str,
        command: &str,
        text: &str,
    ) -> rtk_bridges::ingest::VerifiedEvent {
        self.slack_command_in(user, command, text, "channel").await
    }
    /// The same typed in `channel`.
    pub async fn slack_command_in(
        &self,
        user: &str,
        command: &str,
        text: &str,
        channel: &str,
    ) -> rtk_bridges::ingest::VerifiedEvent {
        let body: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("command", command)
            .append_pair("text", text)
            .append_pair("team_id", "team")
            .append_pair("user_id", user)
            .append_pair("channel_id", channel)
            .finish();
        let now = self.world.pki.now();
        rtk_bridges::ingest::Verifier::Slack {
            signing_secret: SecretHandleId::from_bytes([21; 16]),
        }
        .verify(
            "slack/team",
            &slack_headers(body.as_bytes(), now),
            zeroize::Zeroizing::new(body.clone().into_bytes()),
            now,
            &ProviderMac,
            &self.world.pki.pool,
        )
        .await
        .unwrap()
    }
}

pub fn account() -> Account {
    account_of("U-bob")
}
pub fn account_of(user: &str) -> Account {
    Account {
        platform: Platform::Slack,
        workspace: "team".into(),
        user: user.into(),
    }
}
/// What Bob's enrolled device signs after the proposal is rendered to him.
pub fn confirmation(
    s: &Scenario,
    proposal: &Proposal,
    channel: CeremonyChannel,
) -> Signed<CeremonyConfirmation> {
    confirmation_of(&s.bob, proposal, channel)
}
/// What `member`'s enrolled device signs after the proposal is rendered to them.
pub fn confirmation_of(
    member: &sdk::Member,
    proposal: &Proposal,
    channel: CeremonyChannel,
) -> Signed<CeremonyConfirmation> {
    let key = rtk_crypto::KeyStore::signing_key(&*member.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: rtk_proto::rendered_digest(proposal, &render(proposal).unwrap()).unwrap(),
            channel,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap()
}
/// The code the bridge posted to Bob's platform account.
pub fn code_sent_to_bob(s: &Scenario) -> String {
    s.code_sent_to("U-bob")
}
impl Base {
    /// The code the bridge posted to the platform account of `user`.
    pub fn code_sent_to(&self, user: &str) -> String {
        let seen = self.fake.seen.lock().unwrap();
        let text = seen
            .iter()
            .filter_map(|seen| serde_json::from_slice::<serde_json::Value>(&seen.body).ok())
            .find(|body| {
                body["channel"] == user
                    && body["text"]
                        .as_str()
                        .is_some_and(|text| text.contains("link code is"))
            })
            .expect("the code goes to the platform account")["text"]
            .as_str()
            .unwrap()
            .to_owned();
        text.split_whitespace()
            .skip_while(|word| *word != "is")
            .nth(1)
            .unwrap()
            .trim_end_matches('.')
            .to_owned()
    }
}
pub async fn challenged(s: &Scenario) -> (MessageRef, Proposal) {
    let bridge = s.member.principal;
    s.adopted().await;
    let registration = s.bridge.registration(s.id).await.unwrap();
    let request = principal::request_link(&s.bob.endpoint, &s.b, s.space, s.id, account())
        .await
        .unwrap();
    // The bridge reads the member's request only once it holds it.
    until(&s.member.endpoint, || async {
        let report = s.bridge.serve_dialogue(&registration).await.unwrap();
        (report.handled > 0).then_some(())
    })
    .await;
    // The bridge serves its dialogue in passes, so a busy space takes more than one.
    let proposal = until(&s.bob.endpoint, || async {
        s.bridge.serve_dialogue(&registration).await.unwrap();
        principal::challenge(&s.bob.endpoint, s.space, bridge, request)
            .await
            .unwrap()
    })
    .await;
    (request, proposal)
}
pub async fn verdict(s: &Scenario, confirmation: MessageRef) -> Option<Outcome> {
    let registration = s.bridge.registration(s.id).await.unwrap();
    until(&s.bob.endpoint, || async {
        s.bridge.serve_dialogue(&registration).await.unwrap();
        principal::link_result(&s.bob.endpoint, s.space, s.member.principal, confirmation)
            .await
            .unwrap()
    })
    .await
}

/// Bob links his platform account, as the ceremony requires.
pub async fn link_bob(s: &Scenario) {
    let (_, proposal) = challenged(s).await;
    let confirm = principal::confirm_link(
        &s.bob.endpoint,
        &s.b,
        s.space,
        s.id,
        proposal.id,
        code_sent_to_bob(s),
        confirmation(s, &proposal, CeremonyChannel::SeparateDevice),
    )
    .await
    .unwrap();
    assert_eq!(verdict(s, confirm).await, None);
}

/// Run a whole journey on the stack the shipped programs give every thread of theirs, workers
/// included. Its debug-build futures nest deeper than 2 MiB allow.
#[allow(dead_code)]
pub fn on_large_stack<F: std::future::Future<Output = ()> + 'static>(journey: fn() -> F) {
    std::thread::Builder::new()
        .stack_size(rtk_env::STACK)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(rtk_env::STACK)
                .enable_all()
                .build()
                .unwrap()
                .block_on(journey())
        })
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

impl Base {
    /// Close the clients and read each database again. Startup compares against
    /// the live home through WSS, even when the pair's own service is gone.
    pub async fn reopen_parties(&mut self) {
        async fn reopen(
            world: &deployment::Deployment,
            member: &mut sdk::Member,
            client: &mut Arc<BrokerClient>,
        ) {
            client.stop().await.unwrap();
            member.seed += 1000;
            let mut config = world.pki.config(member.keystore.clone(), member.seed);
            for platform in Platform::ORDER {
                for descriptor in rtk_bridges::outbound::operation_descriptors(platform).unwrap() {
                    config.operations.register(descriptor).unwrap();
                }
            }
            let db = rtk_store::EndpointStore::open(&member.db).unwrap();
            member.endpoint = rtk_sdk::Endpoint::open(db, config).await.unwrap();
            *client = world.client(member).await;
            assert_eq!(
                client.synchronize_endpoint().await.unwrap(),
                rtk_sdk::StartupState::Normal
            );
            client.register_endpoint_state().await.unwrap();
            client.flush();
            client.refresh_authority().await.unwrap();
        }
        self.pair_sessions.lock().await.clear();
        reopen(&self.world, &mut self.member, &mut self.m).await;
        reopen(&self.world, &mut self.bob, &mut self.b).await;
        reopen(&self.world, &mut self.carol, &mut self.c).await;
        self.restart_bridge();
    }
}

/// Count replies only after the reader has caught up through the retry.
pub async fn bridge_replies(
    s: &Scenario,
    reader: &rtk_sdk::Endpoint,
    after: MessageRef,
) -> Vec<rtk_bridges::dialogue::Dialogue> {
    let sent = s.member.endpoint.space_info(s.space).await.unwrap().cursor;
    sdk::eventually(reader, || async {
        reader.space_info(s.space).await.unwrap().cursor >= sent
    })
    .await;
    rtk_bridges::dialogue::read_all(reader, s.space, after.seq)
        .await
        .unwrap()
        .into_iter()
        .filter(|(record, _)| record.sender == s.member.principal)
        .filter_map(|(_, dialogue)| dialogue)
        .collect()
}
