#![allow(dead_code)]
//! Shared public endpoint call fixture (PRD §6.14, B4).
use crate::common::{self, Member, Pki, WAIT, eventually, introduce, join};
use rtk_calls::{
    machine::{Bandwidth, CallId, SpeakingMode},
    signaling::Sdp,
};
use rtk_policy::SpaceTemplate;
use rtk_proto::{ControlPayload, Payload, PrincipalKind};
use rtk_proto::{Frame, FrameTransport, TransportError};
use rtk_sdk::{BrokerClient, Compose, Connector, SpaceKind, calls::CallCommand};
use rtk_types::{HasOutcome, MessageRef, Outcome, SpaceId, ThreadId};
pub struct Team {
    pub pki: Pki,
    pub _broker: common::SqliteBroker,
    pub a: Member,
    pub b: Member,
    pub ac: std::sync::Arc<BrokerClient>,
    pub bc: std::sync::Arc<BrokerClient>,
    pub space: SpaceId,
    pub thread: ThreadId,
    /// Hold back what the broker sends to `a`'s and `b`'s clients (open unless a test closes them).
    pub gate: Gate,
    pub gate_b: Gate,
}
/// Holds back what one client hears from the broker, so a test decides when that device
/// learns what the sequencer has done. What it sends is never held.
pub struct Gate {
    hear: tokio::sync::watch::Sender<bool>,
}
impl Gate {
    fn new() -> Self {
        Self {
            hear: tokio::sync::watch::channel(true).0,
        }
    }
    /// From now on the client hears nothing, frame by frame, until `release`.
    pub fn hold(&self) {
        self.hear.send_replace(false);
    }
    pub fn release(&self) {
        self.hear.send_replace(true);
    }
    fn connector<C: Connector>(&self, inner: C) -> Gated<C> {
        Gated {
            inner,
            hear: self.hear.clone(),
        }
    }
}
pub struct Gated<C> {
    inner: C,
    hear: tokio::sync::watch::Sender<bool>,
}
impl<C: Connector> Connector for Gated<C> {
    type Transport = GatedTransport<C::Transport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (inner, exporter) = self.inner.connect().await?;
        Ok((
            GatedTransport {
                inner,
                hear: self.hear.clone(),
                held: None,
            },
            exporter,
        ))
    }
}
pub struct GatedTransport<T> {
    inner: T,
    hear: tokio::sync::watch::Sender<bool>,
    held: Option<Frame>,
}
async fn until_open(gate: &tokio::sync::watch::Sender<bool>) -> Result<(), TransportError> {
    let mut open = gate.subscribe();
    while !*open.borrow() {
        open.changed().await.map_err(|_| TransportError::Closed)?;
    }
    Ok(())
}
impl<T: FrameTransport> FrameTransport for GatedTransport<T> {
    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }
    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        self.inner.send(frame).await
    }
    // Cancellation-safe: a frame taken from the inner transport waits in `held`.
    async fn recv(&mut self) -> Result<Frame, TransportError> {
        if self.held.is_none() {
            self.held = Some(self.inner.recv().await?);
        }
        until_open(&self.hear).await?;
        Ok(self.held.take().expect("a frame is held"))
    }
}
/// A member admitted to the team's space after it was created, with its broker connection.
pub struct Guest {
    pub member: Member,
    pub client: std::sync::Arc<BrokerClient>,
    pub gate: Gate,
}
impl Guest {
    pub async fn close(self) {
        stop(self.client).await;
    }
}
/// Complete the recording ceremony for a call `member` is in, on its separated device, and return
/// the announcement it queued.
pub async fn confirm_recording(member: &Member, message: MessageRef) -> rtk_sdk::OutboxId {
    use rtk_crypto::KeyStore;
    use rtk_proto::*;
    let id = member
        .endpoint
        .propose_call_recording(message, member.principal)
        .await
        .unwrap();
    let key = member
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: id,
            class: CeremonyClass::DestinationGrowth,
            decision: CeremonyDecision::Confirm,
            rendered: member.endpoint.proposal(id).await.unwrap().digest,
            channel: CeremonyChannel::SeparateDevice,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    member
        .endpoint
        .approve_with_ceremony(id, confirmation)
        .await
        .unwrap()
}
impl Team {
    /// Enroll a human member as `seed`, introduce it to every member (the team and the guests
    /// admitted before it) and admit it through the ordinary invite / commit / welcome flow,
    /// which commits a new MLS epoch. Nothing waits for the other members to react.
    pub async fn admit_unconfirmed(&self, seed: u64, earlier: &[&Guest]) -> Guest {
        let guest = self.enroll(seed, earlier).await;
        join(&self.pki, &self.a, &self.ac, &guest.member, self.space).await;
        guest
    }
    /// Enroll a human member as `seed`, introduced to every member, with its broker connection,
    /// not yet admitted.
    pub async fn enroll(&self, seed: u64, earlier: &[&Guest]) -> Guest {
        let member = Member::enroll(&self.pki, seed, PrincipalKind::Human).await;
        introduce(&self.a, &member).await;
        introduce(&self.b, &member).await;
        for guest in earlier {
            introduce(&guest.member, &member).await;
        }
        let (client, gate) = self.client_of(&member).await;
        Guest {
            member,
            client,
            gate,
        }
    }
    /// `inviter` admits `guest` up to the Welcome it releases, which the guest has not taken.
    pub async fn welcome_for(
        &self,
        inviter: &Member,
        client: &BrokerClient,
        guest: &Member,
    ) -> rtk_sdk::Welcome {
        let invitation = inviter
            .endpoint
            .invite(self.space, guest.principal)
            .await
            .unwrap();
        let offer = match guest
            .endpoint
            .consider_invitation(invitation)
            .await
            .unwrap()
        {
            rtk_sdk::JoinDecision::Offer(offer) => *offer,
            rtk_sdk::JoinDecision::Held { .. } => {
                common::accept_from_airlock(guest, self.space).await
            }
            rtk_sdk::JoinDecision::Declined => panic!("the invitee's manifest allows the join"),
        };
        let pending = inviter.endpoint.admit(offer).await.unwrap();
        client.wait_accepted(pending.commit, WAIT).await.unwrap();
        inviter.endpoint.welcome(pending).await.unwrap()
    }
    /// `guest` comes back from a disk snapshot and is admitted again under a fresh leaf (§4.6).
    pub async fn restore(&self, mut guest: Guest, snapshot: &[u8]) -> Guest {
        stop(guest.client).await;
        guest.member.restore(&self.pki, snapshot).await;
        let (client, gate) = self.client_of(&guest.member).await;
        let endpoint = &guest.member.endpoint;
        let request = endpoint
            .rejoin_request(self.space, self.a.principal)
            .await
            .unwrap();
        let pending = self.a.endpoint.readmit(request).await.unwrap();
        self.ac.wait_accepted(pending.commit, WAIT).await.unwrap();
        let welcome = self.a.endpoint.welcome(pending).await.unwrap();
        endpoint.accept_welcome(welcome).await.unwrap();
        Guest {
            member: guest.member,
            client,
            gate,
        }
    }
    /// Whether `member` holds the space as `contradicted`.
    pub async fn contradicted(&self, member: &Member) -> bool {
        member.endpoint.space_info(self.space).await.unwrap().state
            == rtk_sdk::SpaceState::Contradicted
    }
    async fn client_of(&self, member: &Member) -> (std::sync::Arc<BrokerClient>, Gate) {
        let gate = Gate::new();
        let client = std::sync::Arc::new(BrokerClient::start(
            member.endpoint.clone(),
            gate.connector(self._broker.connector()),
        ));
        client.connected(WAIT).await.unwrap();
        (client, gate)
    }
    /// The positions at which `device` sequenced something, in order.
    pub async fn sequenced_by(&self, device: rtk_types::DeviceId) -> Vec<rtk_types::Seq> {
        self._broker
            .log(self.space)
            .await
            .iter()
            .filter(|d| d.header.statement.sender_device == device)
            .map(|d| d.annotation.statement.seq)
            .collect()
    }
    /// The position of the last thing sequenced.
    pub async fn tip(&self) -> rtk_types::Seq {
        self._broker
            .log(self.space)
            .await
            .last()
            .unwrap()
            .annotation
            .statement
            .seq
    }
    /// The same, then the other existing member applies the commit and its human confirms the
    /// larger audience (§4.3); returns once a second holder confirmed the newcomer's state.
    pub async fn admit(&self, seed: u64, earlier: &[&Guest]) -> Guest {
        let guest = self.admit_unconfirmed(seed, earlier).await;
        self.catch_up_and_confirm().await;
        self.confirmed(&guest.member).await;
        self.settled().await;
        guest
    }
    /// B has applied everything A has, and confirms the growth.
    pub async fn catch_up_and_confirm(&self) {
        let epoch = self.a.endpoint.space_info(self.space).await.unwrap().epoch;
        eventually(&self.b.endpoint, || async {
            self.b.endpoint.space_info(self.space).await.unwrap().epoch == epoch
        })
        .await;
        self.confirm_growth().await;
    }
    /// Wait until a second holder confirmed the state `member` was handed.
    pub async fn confirmed(&self, member: &Member) {
        eventually(&member.endpoint, || async {
            member
                .endpoint
                .state_confirmation(self.space)
                .await
                .unwrap()
                == rtk_sdk::StateConfirmation::Confirmed
        })
        .await;
    }
    /// The members have applied everything sequenced so far.
    pub async fn settled(&self) {
        let last = self
            ._broker
            .log(self.space)
            .await
            .last()
            .unwrap()
            .annotation
            .statement
            .seq;
        for endpoint in [&self.a.endpoint, &self.b.endpoint] {
            eventually(endpoint, || async {
                endpoint.space_info(self.space).await.unwrap().cursor >= last
            })
            .await;
        }
    }
    /// The other existing member's human confirms the larger audience (§4.3), after which its
    /// controls address the newcomer.
    pub async fn confirm_growth(&self) {
        self.confirm_growth_of(&self.b).await;
    }
    /// The same for any member that has applied the commit.
    pub async fn confirm_growth_of(&self, member: &Member) {
        common::confirm_growth(member, self.space).await;
    }
    pub async fn new() -> Self {
        Self::on(common::system_pki()).await
    }
    /// The team on `pki`, whose clock a test may drive.
    pub async fn on(pki: Pki) -> Self {
        let clock = pki.clock.clone();
        Self::with_a_on(pki, clock).await
    }
    /// The same, with A's device on a clock of its own.
    pub async fn with_a_on(mut pki: Pki, clock: std::sync::Arc<dyn rtk_env::Clock>) -> Self {
        let broker = pki.sqlite_broker();
        let shared = std::mem::replace(&mut pki.clock, clock);
        let a = Member::enroll(&pki, 15001, PrincipalKind::Human).await;
        pki.clock = shared;
        let b = Member::enroll(&pki, 15002, PrincipalKind::Human).await;
        introduce(&a, &b).await;
        let gate = Gate::new();
        let ac = std::sync::Arc::new(BrokerClient::start(
            a.endpoint.clone(),
            gate.connector(broker.connector()),
        ));
        let gate_b = Gate::new();
        let bc = std::sync::Arc::new(BrokerClient::start(
            b.endpoint.clone(),
            gate_b.connector(broker.connector()),
        ));
        ac.connected(WAIT).await.unwrap();
        bc.connected(WAIT).await.unwrap();
        // Calls exist only where every member holds call state (PRD §23.4): the space requires
        // `call.sframe` from its creation.
        let space = a
            .endpoint
            .create_named_space(
                pki.template(SpaceTemplate::Team),
                SpaceKind::Group,
                calls_space("team"),
            )
            .await
            .unwrap();
        join(&pki, &a, &ac, &b, space).await;
        let thread = a.endpoint.space_info(space).await.unwrap().main_thread;
        let team = Self {
            pki,
            _broker: broker,
            a,
            b,
            ac,
            bc,
            space,
            thread,
            gate,
            gate_b,
        };
        let info = team.a.endpoint.space_info(team.space).await.unwrap();
        let declaration = rtk_labels::inventory::EgressDeclaration {
            space: team.space,
            member: team.a.principal,
            device: team.a.device,
            policy_generation: info.policy_generation,
            issued_at: team.pki.now(),
            refresh_interval: rtk_types::DurationMs::from_days(1),
            destinations: vec![],
            persists_plaintext_to_disk: false,
            user_backup: false,
            backup_includes_custodian_keys: false,
            unmediated_paths: vec![],
            unknown_paths: vec![],
        };
        let id = team
            .a
            .endpoint
            .publish_egress_declaration(declaration, None)
            .await
            .unwrap();
        let seq = team.ac.wait_accepted(id, WAIT).await.unwrap();
        eventually(&team.b.endpoint, || async {
            team.b.endpoint.space_info(team.space).await.unwrap().cursor >= seq
        })
        .await;
        team.settled().await;
        team.rights(team.a.principal, true, true).await;
        team
    }
    /// Confer or remove `call:start` / `call:join` through the space's authority publication.
    pub async fn rights(&self, who: rtk_types::PrincipalId, start: bool, join: bool) {
        self.set_rights(who, &[("call:start", start), ("call:join", join)])
            .await;
    }
    /// Confer `right` through the space's authority publication.
    pub async fn grant(&self, who: rtk_types::PrincipalId, right: &str) {
        self.set_rights(who, &[(right, true)]).await;
    }
    /// Confer or remove `call:start` / `call:join`, waiting only until `members` applied it.
    pub async fn rights_heard_by(
        &self,
        who: rtk_types::PrincipalId,
        start: bool,
        join: bool,
        members: &[&Member],
    ) {
        let seq = self
            .publish_rights(who, &[("call:start", start), ("call:join", join)])
            .await;
        for member in members {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(self.space).await.unwrap().cursor >= seq
            })
            .await;
        }
    }
    /// Enroll a human member as `seed` that records A's and B's identity facts but only B's
    /// device posture, with its broker connection, not yet admitted.
    pub async fn enroll_without_postures(&self, seed: u64) -> Guest {
        let member = Member::enroll(&self.pki, seed, PrincipalKind::Human).await;
        introduce(&self.b, &member).await;
        self.a
            .endpoint
            .record_principal(member.facts.clone())
            .await
            .unwrap();
        member
            .endpoint
            .record_principal(self.a.facts.clone())
            .await
            .unwrap();
        self.a
            .endpoint
            .record_posture(
                member
                    .endpoint
                    .posture(member.device)
                    .await
                    .unwrap()
                    .unwrap(),
            )
            .await
            .unwrap();
        let (client, gate) = self.client_of(&member).await;
        Guest {
            member,
            client,
            gate,
        }
    }
    async fn set_rights(&self, who: rtk_types::PrincipalId, changes: &[(&str, bool)]) {
        let seq = self.publish_rights(who, changes).await;
        eventually(&self.b.endpoint, || async {
            self.b.endpoint.space_info(self.space).await.unwrap().cursor >= seq
        })
        .await;
    }
    async fn publish_rights(
        &self,
        who: rtk_types::PrincipalId,
        changes: &[(&str, bool)],
    ) -> rtk_types::Seq {
        let id = self.queue_rights(who, changes).await;
        self.ac.wait_accepted(id, WAIT).await.unwrap()
    }
    /// The same, without waiting for the sequencer.
    pub async fn queue_rights(
        &self,
        who: rtk_types::PrincipalId,
        changes: &[(&str, bool)],
    ) -> rtk_sdk::OutboxId {
        let mut rights = self
            .a
            .endpoint
            .authority_view(self.space, who)
            .await
            .unwrap()
            .rights;
        for (name, on) in changes {
            let right = rtk_policy::Right::new(*name).unwrap();
            if *on {
                rights.insert(right);
            } else {
                rights.remove(&right);
            }
        }
        self.a
            .endpoint
            .publish_authority(
                self.space,
                who,
                rtk_sdk::AuthorityRules {
                    rights: Some(rights),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
    }
    pub async fn start(&self) -> MessageRef {
        let id = self
            .a
            .endpoint
            .call_command(self.space, self.thread, start_command())
            .await
            .unwrap();
        self.ac.wait_accepted(id, WAIT).await.unwrap();
        let message = self.a.endpoint.sent_ref(id).await.unwrap();
        eventually(&self.b.endpoint, || async {
            self.b.endpoint.call_session(message).await.is_ok()
        })
        .await;
        message
    }
    pub async fn raw(
        &self,
        member: &Member,
        client: &BrokerClient,
        command: CallCommand,
        expected: Outcome,
    ) {
        let body = rtk_codec::to_vec(&command).unwrap();
        self.raw_control(member, client, "rtk-sdk.call/1", body, expected)
            .await;
    }
    /// Send a sealed control to the whole roster as it is, without the endpoint's preview,
    /// and expect the receivers (the sender included) to refuse it with `expected`.
    pub async fn raw_control(
        &self,
        member: &Member,
        client: &BrokerClient,
        name: &str,
        body: Vec<u8>,
        expected: Outcome,
    ) {
        let mut compose = Compose::new(
            self.space,
            self.thread,
            Payload::Control(ControlPayload::Domain {
                name: name.into(),
                body,
            }),
        );
        compose.audience = rtk_proto::Audience::Principals(
            member
                .endpoint
                .space_info(self.space)
                .await
                .unwrap()
                .members,
        );
        let id = member.endpoint.send(compose).await.unwrap();
        assert_eq!(
            client.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
            expected
        );
    }
    /// Queue a sealed control for the whole roster without waiting for the sequencer.
    pub async fn send_control(
        &self,
        member: &Member,
        name: &str,
        body: Vec<u8>,
    ) -> rtk_sdk::OutboxId {
        let audience = member
            .endpoint
            .space_info(self.space)
            .await
            .unwrap()
            .members;
        self.send_control_to(member, name, body, audience).await
    }
    /// Queue a sealed control for `audience` without waiting for the sequencer.
    pub async fn send_control_to(
        &self,
        member: &Member,
        name: &str,
        body: Vec<u8>,
        audience: std::collections::BTreeSet<rtk_types::PrincipalId>,
    ) -> rtk_sdk::OutboxId {
        let mut compose = Compose::new(
            self.space,
            self.thread,
            Payload::Control(ControlPayload::Domain {
                name: name.into(),
                body,
            }),
        );
        compose.audience = rtk_proto::Audience::Principals(audience);
        member.endpoint.send(compose).await.unwrap()
    }
    pub async fn command(&self, member: &Member, client: &BrokerClient, command: CallCommand) {
        let id = member
            .endpoint
            .call_command(self.space, self.thread, command)
            .await
            .unwrap();
        let seq = client.wait_accepted(id, WAIT).await.unwrap();
        eventually(&self.a.endpoint, || async {
            self.a.endpoint.space_info(self.space).await.unwrap().cursor >= seq
        })
        .await;
        eventually(&self.b.endpoint, || async {
            self.b.endpoint.space_info(self.space).await.unwrap().cursor >= seq
        })
        .await;
    }
    pub async fn join_command(&self, member: &Member, message: MessageRef) -> CallCommand {
        join_command(member, message).await
    }
    /// The answer the call's forwarder gives `device` for the offer sequenced for it.
    pub async fn forwarder_answer(&self, message: MessageRef, device: rtk_types::DeviceId) -> Sdp {
        let state = self.a.endpoint.call_session(message).await.unwrap();
        let now = std::time::Instant::now();
        let mut forwarder =
            rtk_calls::media::Forwarder::new(&state.call, state.forwarder, now).unwrap();
        let (answer, _) = forwarder
            .join(&state.call, device, state.offers[&device].as_str(), now)
            .unwrap();
        Sdp::new(answer).unwrap()
    }
    pub async fn close(self) {
        stop(self.ac).await;
        stop(self.bc).await;
    }
}

/// The announcement of a hidden call for up to three participants.
/// `member`'s request to join the call that `message` announced.
pub async fn join_command(member: &Member, message: MessageRef) -> CallCommand {
    let keys = member.endpoint.prepare_call_media(message).await.unwrap();
    let stream = keys.context().stream;
    let epoch = keys.context().epoch;
    let state = member.endpoint.call_session(message).await.unwrap();
    let (_, offer, _) = rtk_calls::media::Endpoint::new(
        keys,
        state.call.cap(),
        state.call.mode(),
        "127.0.0.1:41002".parse().unwrap(),
        state.forwarder,
        std::time::Instant::now(),
    )
    .unwrap();
    CallCommand::Join {
        announcement: message,
        epoch,
        stream,
        offer: Sdp::new(offer).unwrap(),
    }
}

pub fn start_command() -> CallCommand {
    CallCommand::Start {
        id: CallId([7; 16]),
        forwarder: "127.0.0.1:41001".parse().unwrap(),
        forwarded_by: None,
        bandwidth: Bandwidth {
            downlink_bps: 160_000,
            stream_bps: 80_000,
        },
        mode: SpeakingMode::Hidden,
    }
}

/// The creation options of a team space that requires `call.sframe`.
pub fn calls_space(name: &str) -> rtk_sdk::space_management::CreationOptions {
    rtk_sdk::space_management::CreationOptions {
        name: name.into(),
        policy: None,
        confidentiality: rtk_types::Confidentiality::Sealed,
        discoverability: rtk_types::Discoverability::Private,
        default_burn: None,
        retention: None,
        group: rtk_mls::GroupPolicy {
            required: ["call.sframe".parse().unwrap()].into(),
            history: rtk_mls::HistoryPolicy::None,
            ..Default::default()
        },
        witness_k: None,
        kt_max_staleness: None,
        verified_within: None,
    }
}

async fn stop(mut client: std::sync::Arc<BrokerClient>) {
    tokio::time::timeout(WAIT, async move {
        loop {
            match std::sync::Arc::try_unwrap(client) {
                Ok(client) => {
                    client.stop().await.unwrap();
                    break;
                }
                Err(held) => client = held,
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
