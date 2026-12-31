#![allow(dead_code)]
//! Shared steps of the identity lifecycle tests: new devices of the fixture's org, ceremony
//! confirmations, `enroll` steps and the outcomes they report.
#[path = "passkey.rs"]
mod passkey;
#[allow(
    unused_imports,
    reason = "not every test that shares these steps uses a passkey"
)]
pub use passkey::*;

use crate::api;
use crate::support::{self, Fixture};
use rtk_api::{dto::*, ops};
use rtk_crypto::{KeyStore, SigningKey};
use rtk_proto::Signed;
use rtk_types::{Outcome, ProposalId};
use rtkd_core::endpoint::{EndpointRuntime, RemoteBrokerProvision};
use std::sync::Arc;

pub fn proposed<T: std::fmt::Debug>(response: Response<T>, expected: Outcome) -> ProposalId {
    match response.reply {
        Reply::Reported {
            outcome,
            proposal_id: Some(proposal),
            ..
        } if outcome == expected => proposal,
        reply => panic!("expected {expected} with a proposal: {reply:?}"),
    }
}

pub fn reported<T: std::fmt::Debug>(response: Response<T>, expected: Outcome) {
    assert!(
        matches!(response.reply, Reply::Reported { ref outcome, .. } if *outcome == expected),
        "expected {expected}, got {response:?}"
    );
}

/// A daemon state directory provisioned for the fixture's org and broker, as a prospective
/// device starts out: it holds the org's public trust only (no org key), no identity and no
/// space.
pub async fn new_device(f: &Fixture) -> (tempfile::TempDir, Arc<EndpointRuntime>) {
    let dir = tempfile::tempdir().unwrap();
    let anchor = f.members[0].broker_anchor().await.unwrap();
    std::fs::write(dir.path().join("daemon.org"), anchor.org.as_bytes()).unwrap();
    let broker = f.dirs[0].path().join("broker");
    std::fs::write(
        dir.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&RemoteBrokerProvision {
            server_rotations: Vec::new(),
            endpoint: f.address.clone(),
            ca: std::fs::read(broker.join("tls.der")).unwrap(),
            broker: rtk_sdk::local_broker::key(&broker).unwrap(),
            anchor,
            addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
            behind_proxy: false,
        })
        .unwrap(),
    )
    .unwrap();
    // The log the fixture's members proved themselves in.
    support::static_kt::pin(dir.path());
    let runtime = Arc::new(EndpointRuntime::open(dir.path()).await.unwrap());
    (dir, runtime)
}

/// [`new_device`], with the device key the new daemon generated, for confirming ceremonies on
/// it as its separated channel would.
pub async fn new_device_with_key(
    f: &Fixture,
) -> (tempfile::TempDir, Arc<EndpointRuntime>, SigningKey) {
    let (dir, runtime) = new_device(f).await;
    drop(runtime);
    let key = support::keys(dir.path())
        .await
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let runtime = Arc::new(EndpointRuntime::open(dir.path()).await.unwrap());
    (dir, runtime, key)
}

/// The keys a new daemon generated: its device key, and the working and offline controller keys
/// the principal it enrolls as with a ticket takes as its controller set.
pub struct DeviceKeys {
    pub device: SigningKey,
    pub working: SigningKey,
    pub recovery: SigningKey,
}

/// [`new_device`], with the keys the new daemon generated.
pub async fn new_device_with_keys(
    f: &Fixture,
) -> (tempfile::TempDir, Arc<EndpointRuntime>, DeviceKeys) {
    let (dir, runtime) = new_device(f).await;
    drop(runtime);
    let store = support::keys(dir.path()).await;
    let key = |name: &str| store.signing_key(name).unwrap().unwrap();
    let keys = DeviceKeys {
        device: key(rtk_sdk::DEVICE_KEY),
        working: key("daemon-working-controller"),
        recovery: key("daemon-recovery-controller"),
    };
    drop(store);
    let runtime = Arc::new(EndpointRuntime::open(dir.path()).await.unwrap());
    (dir, runtime, keys)
}

/// A ceremony confirmation of `proposal`, signed on the approving device over exactly the
/// rendering this library produces.
pub async fn confirmation(
    a: &api::Api,
    endpoint: &rtk_sdk::Endpoint,
    device: &SigningKey,
    proposal: ProposalId,
) -> Rce<Signed<rtk_proto::CeremonyConfirmation>> {
    let view = api::completed(
        a.call::<ops::ProposalGet>(&ProposalRequest { proposal })
            .await,
    );
    let rendered = endpoint
        .render_proposal(&view.proposal.decode().unwrap())
        .unwrap();
    Rce::new(
        &Signed::sign(
            rtk_proto::CeremonyConfirmation {
                proposal,
                class: rendered.proposal.class,
                decision: rtk_proto::CeremonyDecision::Confirm,
                rendered: rendered.digest,
                channel: rtk_proto::CeremonyChannel::SeparateDevice,
                device: endpoint.device(),
                confirmed_at: endpoint.now(),
            },
            device,
        )
        .unwrap(),
    )
    .unwrap()
}

/// Run the out-of-band link between member 0's daemon `a` and the new device's daemon `d`:
/// invitation, offer, and the device-linking ceremony confirmed on the approving device.
pub async fn approve_link(
    f: &Fixture,
    a: &api::Api,
    d: &api::Api,
) -> Rce<rtk_identity::LinkApproval> {
    let invitation = api::completed(a.call::<ops::Enroll>(&enroll(EnrollLink::Invite)).await)
        .invitation
        .unwrap();
    let offer = api::completed(
        d.call::<ops::Enroll>(&enroll(EnrollLink::Offer {
            invitation: invitation.clone(),
        }))
        .await,
    )
    .offer
    .unwrap();
    let approve = enroll(EnrollLink::Approve { invitation, offer });
    let proposal = proposed(
        a.call::<ops::Enroll>(&approve).await,
        Outcome::CeremonyRequired,
    );
    reported(
        a.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(
                confirmation(a, f.members[0].endpoint(), &f.devices[0], proposal).await,
            ),
            proposal,
        })
        .await,
        Outcome::DurablyQueued,
    );
    api::completed(a.call::<ops::Enroll>(&approve).await)
        .approval
        .unwrap()
}

pub fn enroll(link: EnrollLink) -> EnrollRequest {
    EnrollRequest {
        new_device: false,
        principal: None,
        display_name: String::new(),
        org: None,
        link: Some(link),
    }
}

/// Install `approval` on the new device and restart its daemon on the identity it admits,
/// connected to the fixture's broker.
pub async fn install(
    f: &Fixture,
    dir: &tempfile::TempDir,
    d: api::Api,
    runtime: Arc<EndpointRuntime>,
    approval: Rce<rtk_identity::LinkApproval>,
) -> (Arc<EndpointRuntime>, api::Api) {
    api::completed(
        d.call::<ops::Enroll>(&enroll(EnrollLink::Install { approval }))
            .await,
    );
    d.close().await;
    drop(runtime);
    let runtime = Arc::new(EndpointRuntime::open(dir.path()).await.unwrap());
    support::connect(&runtime, &f.address).await;
    let d = api::Api::start(dir.path(), runtime.clone()).await;
    (runtime, d)
}

/// A posture for `device`, as the org's classifier declares it: its controller keys held apart
/// from the agent host, so a ceremony confirmed on it is separated.
pub fn posture(
    f: &Fixture,
    principal: rtk_types::PrincipalId,
    device: rtk_types::DeviceId,
    controllers: &rtk_proto::ControllerSet,
    now: rtk_types::Timestamp,
) -> Signed<rtk_sdk::MemberPosture> {
    let separated = rtk_types::ControllerSeparation::Cc1;
    classified(f, principal, device, controllers, now, separated)
}

/// The org's classifier declares `device` and where its controller keys are.
pub fn classified(
    f: &Fixture,
    principal: rtk_types::PrincipalId,
    device: rtk_types::DeviceId,
    controllers: &rtk_proto::ControllerSet,
    now: rtk_types::Timestamp,
    separation: rtk_types::ControllerSeparation,
) -> Signed<rtk_sdk::MemberPosture> {
    let root = &f
        .shared_keys
        .iter()
        .find(|(name, _)| *name == "daemon-org-root")
        .unwrap()
        .1;
    Signed::sign(
        rtk_sdk::MemberPosture {
            principal,
            device,
            generation: rtk_types::Generation(now.as_millis()),
            at: now,
            expires: now.saturating_add(rtk_types::DurationMs::from_days(1)),
            declaration: rtk_policy::MemberDeclaration {
                controller_separation: separation,
                ..Default::default()
            },
            controllers: controllers
                .keys()
                .iter()
                .cloned()
                .map(|key| rtk_sdk::ControllerLocation {
                    key,
                    separation,
                    on_agent_host: separation == rtk_types::ControllerSeparation::Cc3,
                })
                .collect(),
            issued: None,
        },
        root,
    )
    .unwrap()
}

/// An SSH Ed25519 key, as `ssh-keygen` makes one, signing statements in the controller
/// namespace (§4.11).
pub struct SshKey(ssh_key::PrivateKey);

impl SshKey {
    pub fn from_seed(seed: u8) -> Self {
        SshKey(ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]).into())
    }

    /// Its public key line as key material.
    pub fn material(&self) -> rtk_proto::KeyMaterial {
        rtk_proto::KeyMaterial::Ssh(self.0.public_key().to_openssh().unwrap())
    }

    /// Its armored `sshsig` signature over `value` as a statement of `class`.
    pub fn sign<T: serde::Serialize>(
        &self,
        class: rtk_crypto::StatementClass,
        value: &T,
    ) -> String {
        self.0
            .sign(
                rtk_crypto::SSHSIG_CONTROLLER_NAMESPACE,
                ssh_key::HashAlg::Sha512,
                &rtk_crypto::signed_bytes(class, value).unwrap(),
            )
            .unwrap()
            .to_pem(ssh_key::LineEnding::LF)
            .unwrap()
    }
}
