#![allow(dead_code)]
//! Shared public endpoint call fixture (PRD §6.14, B4).
use crate::common::{self, Member, Pki, WAIT, eventually, introduce, join};
use rtk_calls::{
    machine::{Bandwidth, CallId, SpeakingMode},
    signaling::Sdp,
};
use rtk_policy::SpaceTemplate;
use rtk_proto::{ControlPayload, Payload, PrincipalKind};
use rtk_sdk::{BrokerClient, Compose, SpaceKind, calls::CallCommand};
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
        Guest { member, client }
    }
    pub async fn new() -> Self {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let a = Member::enroll(&pki, 15001, PrincipalKind::Human).await;
        let b = Member::enroll(&pki, 15002, PrincipalKind::Human).await;
        introduce(&a, &b).await;
        let ac = std::sync::Arc::new(BrokerClient::start(a.endpoint.clone(), broker.connector()));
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
        let mut rights = self
            .a
            .endpoint
            .authority_view(self.space, who)
            .await
            .unwrap()
            .rights;
        for (name, on) in [("call:start", start), ("call:join", join)] {
            let right = rtk_policy::Right::new(name).unwrap();
            if on {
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
        let mut compose = Compose::new(
            self.space,
            self.thread,
            Payload::Control(ControlPayload::Domain {
                name: "rtk-sdk.call/1".into(),
                body: rtk_codec::to_vec(&command).unwrap(),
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
