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
    /// Holds back what the broker sends to `a`'s client (open unless a test closes it).
    pub gate: Gate,
}
/// Holds back the frames the broker sends to one client, so a test decides when that device
/// learns what the sequencer has done. Sending is never held.
pub struct Gate {
    open: tokio::sync::watch::Sender<bool>,
    /// How many acceptances still pass before the gate closes of itself.
    passes: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
impl Gate {
    fn new() -> Self {
        Self {
            open: tokio::sync::watch::channel(true).0,
            passes: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
        }
    }
    /// Close the gate once `accepts` more acceptances have passed through: the next one, and
    /// everything the broker sends after it, waits for `release`.
    pub fn hold_after(&self, accepts: u64) {
        self.passes
            .store(accepts, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn release(&self) {
        self.passes
            .store(u64::MAX, std::sync::atomic::Ordering::SeqCst);
        self.open.send_replace(true);
    }
    fn connector<C: Connector>(&self, inner: C) -> Gated<C> {
        Gated {
            inner,
            open: self.open.clone(),
            passes: self.passes.clone(),
        }
    }
}
pub struct Gated<C> {
    inner: C,
    open: tokio::sync::watch::Sender<bool>,
    passes: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
impl<C: Connector> Connector for Gated<C> {
    type Transport = GatedTransport<C::Transport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (inner, exporter) = self.inner.connect().await?;
        Ok((
            GatedTransport {
                inner,
                open: self.open.clone(),
                passes: self.passes.clone(),
                held: None,
            },
            exporter,
        ))
    }
}
pub struct GatedTransport<T> {
    inner: T,
    open: tokio::sync::watch::Sender<bool>,
    passes: std::sync::Arc<std::sync::atomic::AtomicU64>,
    held: Option<Frame>,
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
        use std::sync::atomic::Ordering::SeqCst;
        if self.held.is_none() {
            let frame = self.inner.recv().await?;
            if frame.is::<rtk_proto::SendAccepted>() {
                let left = self.passes.load(SeqCst);
                if left == 0 {
                    self.open.send_replace(false);
                } else if left != u64::MAX {
                    self.passes.store(left - 1, SeqCst);
                }
            }
            self.held = Some(frame);
        }
        let mut open = self.open.subscribe();
        while !*open.borrow() {
            open.changed().await.map_err(|_| TransportError::Closed)?;
        }
        Ok(self.held.take().expect("a frame is held"))
    }
}
/// A member admitted to the team's space after it was created, with its broker connection.
pub struct Guest {
    pub member: Member,
    pub client: std::sync::Arc<BrokerClient>,
}
impl Guest {
    pub async fn close(self) {
        stop(self.client).await;
    }
}
impl Team {
    /// Enroll a human member as `seed`, introduce it to every member (the team and the guests
    /// admitted before it) and admit it through the ordinary invite / commit / welcome flow,
    /// which commits a new MLS epoch.
    pub async fn admit(&self, seed: u64, earlier: &[&Guest]) -> Guest {
        let member = Member::enroll(&self.pki, seed, PrincipalKind::Human).await;
        introduce(&self.a, &member).await;
        introduce(&self.b, &member).await;
        for guest in earlier {
            introduce(&guest.member, &member).await;
        }
        let client = std::sync::Arc::new(BrokerClient::start(
            member.endpoint.clone(),
            self._broker.connector(),
        ));
        client.connected(WAIT).await.unwrap();
        join(&self.pki, &self.a, &self.ac, &member, self.space).await;
        // The other existing member applies the commit; its human confirms the larger audience
        // (§4.3), after which its controls address the newcomer.
        let epoch = self.a.endpoint.space_info(self.space).await.unwrap().epoch;
        eventually(&self.b.endpoint, || async {
            self.b.endpoint.space_info(self.space).await.unwrap().epoch == epoch
        })
        .await;
        self.confirm_growth().await;
        Guest { member, client }
    }
    /// Admit a new member through A's commit while A hears nothing from the sequencer after the
    /// carrier's acceptance. Returns the newcomer, the commit's position and A's pending
    /// admission, with B on the new epoch and its human's confirmation given: the commit is
    /// sequenced, B's window is open and A, which has not heard, has a commit pending.
    pub async fn admission_in_flight(&self) -> (Member, rtk_types::Seq, rtk_sdk::PendingAdmission) {
        let c = Member::enroll(&self.pki, 15003, PrincipalKind::Human).await;
        introduce(&self.a, &c).await;
        introduce(&self.b, &c).await;
        let epoch = self.b.endpoint.space_info(self.space).await.unwrap().epoch;
        self.gate.hold_after(1);
        let invitation = self
            .a
            .endpoint
            .invite(self.space, c.principal)
            .await
            .unwrap();
        let offer = match c.endpoint.consider_invitation(invitation).await.unwrap() {
            rtk_sdk::JoinDecision::Offer(offer) => *offer,
            rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&c, self.space).await,
            rtk_sdk::JoinDecision::Declined => panic!("the invitee's manifest allows the join"),
        };
        let pending = self.a.endpoint.admit(offer).await.unwrap();
        self.ac.flush();
        eventually(&self.b.endpoint, || async {
            self.b.endpoint.space_info(self.space).await.unwrap().epoch > epoch
        })
        .await;
        let commit = self.b.endpoint.space_info(self.space).await.unwrap().cursor;
        self.confirm_growth().await;
        (c, commit, pending)
    }
    /// Let A hear the sequencer again, finish the admission started by `admission_in_flight`
    /// and wait until every member has applied everything sequenced so far. `client` is the
    /// newcomer's connection to the broker.
    pub async fn finish_admission(
        &self,
        c: &Member,
        client: &BrokerClient,
        pending: rtk_sdk::PendingAdmission,
    ) {
        client.connected(WAIT).await.unwrap();
        self.gate.release();
        self.ac.wait_accepted(pending.commit, WAIT).await.unwrap();
        let welcome = self.a.endpoint.welcome(pending).await.unwrap();
        c.endpoint.accept_welcome(welcome).await.unwrap();
        let last = self
            ._broker
            .log(self.space)
            .await
            .last()
            .unwrap()
            .annotation
            .statement
            .seq;
        for endpoint in [&self.a.endpoint, &self.b.endpoint, &c.endpoint] {
            eventually(endpoint, || async {
                endpoint.space_info(self.space).await.unwrap().cursor >= last
            })
            .await;
        }
    }
    /// The other existing member's human confirms the larger audience (§4.3), after which its
    /// controls address the newcomer.
    pub async fn confirm_growth(&self) {
        let changes = self
            .b
            .endpoint
            .membership_changes(self.space)
            .await
            .unwrap();
        if let Some(proposal) = changes.proposal {
            let key = rtk_crypto::KeyStore::signing_key(&*self.b.keystore, rtk_sdk::DEVICE_KEY)
                .unwrap()
                .unwrap();
            let confirmation = rtk_proto::Signed::sign(
                rtk_proto::CeremonyConfirmation {
                    proposal: proposal.id,
                    class: rtk_proto::CeremonyClass::DestinationGrowth,
                    decision: rtk_proto::CeremonyDecision::Confirm,
                    rendered: rtk_proto::rendered_digest(&proposal, &changes.rendered).unwrap(),
                    channel: rtk_proto::CeremonyChannel::SeparateDevice,
                    device: self.b.device,
                    confirmed_at: self.b.endpoint.now(),
                },
                &key,
            )
            .unwrap();
            self.b
                .endpoint
                .acknowledge_membership(self.space, Some(confirmation))
                .await
                .unwrap();
        }
    }
    pub async fn new() -> Self {
        Self::on(common::system_pki()).await
    }
    /// The team on `pki`, whose clock a test may drive.
    pub async fn on(pki: Pki) -> Self {
        let broker = pki.sqlite_broker();
        let a = Member::enroll(&pki, 15001, PrincipalKind::Human).await;
        let b = Member::enroll(&pki, 15002, PrincipalKind::Human).await;
        introduce(&a, &b).await;
        let gate = Gate::new();
        let ac = std::sync::Arc::new(BrokerClient::start(
            a.endpoint.clone(),
            gate.connector(broker.connector()),
        ));
        let bc = std::sync::Arc::new(BrokerClient::start(b.endpoint.clone(), broker.connector()));
        ac.connected(WAIT).await.unwrap();
        bc.connected(WAIT).await.unwrap();
        let space = a
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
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
    async fn set_rights(&self, who: rtk_types::PrincipalId, changes: &[(&str, bool)]) {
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
        let id = self
            .a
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
            .unwrap();
        let seq = self.ac.wait_accepted(id, WAIT).await.unwrap();
        eventually(&self.b.endpoint, || async {
            self.b.endpoint.space_info(self.space).await.unwrap().cursor >= seq
        })
        .await;
    }
    pub async fn start(&self) -> MessageRef {
        let id = self
            .a
            .endpoint
            .call_command(
                self.space,
                self.thread,
                CallCommand::Start {
                    id: CallId([7; 16]),
                    forwarder: "127.0.0.1:41001".parse().unwrap(),
                    bandwidth: Bandwidth {
                        downlink_bps: 160_000,
                        stream_bps: 80_000,
                    },
                    mode: SpeakingMode::Hidden,
                },
            )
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
