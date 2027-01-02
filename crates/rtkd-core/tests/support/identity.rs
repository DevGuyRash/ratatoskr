#![allow(dead_code)]
//! Shared steps of the identity lifecycle tests: new devices of the fixture's org, ceremony
//! confirmations, `enroll` steps and the outcomes they report.
#[path = "passkey.rs"]
mod passkey;
#[path = "passkey_enrollment.rs"]
mod passkey_enrollment;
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

pub fn owner_shell(a: &api::Api) -> (rtkd_core::ops::DispatchContext, rtkd_core::api::ApiCaller) {
    let mut context = (*a.context()).clone();
    let token = context.tokens.mint(&mut rand_core::OsRng).unwrap();
    context.agents = rtkd_core::api::AgentDirectory::new(token.id());
    let caller = rtkd_core::api::ApiCaller {
        uid: rtk_ipc::current_user_id(),
        token: token.id(),
        frontend: None,
        administrator: false,
        person: false,
    };
    (context, caller)
}

/// Make `keys`, and nothing else, the controllers of the daemon behind `context`, as
/// `rtk enroll --security-key` does with them plugged in. `lost` is one whose place the first takes.
/// Gives back what the person reads.
pub async fn decide_with(
    context: &rtkd_core::ops::DispatchContext,
    owner: rtkd_core::api::ApiCaller,
    keys: &[&Passkey],
    lost: Option<rtk_proto::ControllerKeyId>,
) -> String {
    use rtkd_core::security_key::{KeyAnswer, KeyStep};
    let plan = context
        .key_step(
            owner,
            KeyStep::Plan {
                keys: keys
                    .iter()
                    .map(|key| Rce::new(&key.material()).unwrap())
                    .collect(),
                replaces: lost,
            },
        )
        .await
        .unwrap();
    let KeyAnswer::Plan { plan, touches } = serde_json::from_value(plan).unwrap() else {
        panic!("a plan");
    };
    let signatures = touches
        .iter()
        .map(|touch| {
            let asked = touch.key.decode().unwrap();
            let key = keys.iter().find(|key| key.material() == asked).unwrap();
            Rce::new(&key.touched(&touch.bytes)).unwrap()
        })
        .collect();
    let done = context
        .key_step(owner, KeyStep::Carry { plan, signatures })
        .await
        .unwrap();
    done.pointer("/reply/result/note")
        .and_then(serde_json::Value::as_str)
        .unwrap()
        .to_owned()
}

/// What `key` signs over `proposal` as the daemon behind `context` shows it, or over the text whose
/// digest is `rendered`.
pub async fn touch(
    context: &Arc<rtkd_core::ops::DispatchContext>,
    owner: rtkd_core::api::ApiCaller,
    proposal: ProposalId,
    key: &Passkey,
    rendered: Option<rtk_proto::RenderedDigest>,
) -> (rtk_proto::PresenceStatement, rtk_proto::Presence) {
    let shown = decided(
        context,
        owner,
        proposal,
        rtkd_core::ceremony::KeyAnswer::Show,
    )
    .await
    .unwrap();
    let shown: rtkd_core::security_key::Shown = serde_json::from_value(shown).unwrap();
    let read = rtk_sdk::render_proposal(&shown.proposal.decode().unwrap()).unwrap();
    let statement = rtk_proto::PresenceStatement {
        proposal,
        class: read.proposal.class,
        decision: rtk_proto::CeremonyDecision::Confirm,
        rendered: rendered.unwrap_or(read.digest),
        device: shown.device,
        confirmed_at: shown.at,
    };
    let bytes =
        rtk_crypto::signed_bytes(rtk_proto::sign::classes::CEREMONY_PRESENCE, &statement).unwrap();
    let presence = rtk_proto::Presence {
        key: key.material().id().unwrap(),
        signature: key.touched(&bytes),
    };
    (statement, presence)
}

/// Hand what [`touch`] signed to the daemon, as `rtk confirm --security-key` does.
pub async fn by_key(
    context: &Arc<rtkd_core::ops::DispatchContext>,
    owner: rtkd_core::api::ApiCaller,
    proposal: ProposalId,
    (statement, presence): &(rtk_proto::PresenceStatement, rtk_proto::Presence),
) -> rtkd_core::Result<serde_json::Value> {
    let touched = rtkd_core::security_key::Touched {
        presence: Rce::new(presence).unwrap(),
        secret_grants: vec![],
        confirmed_at: statement.confirmed_at,
    };
    let answer = rtkd_core::ceremony::KeyAnswer::Touched(touched);
    decided(context, owner, proposal, answer).await
}

async fn decided(
    context: &Arc<rtkd_core::ops::DispatchContext>,
    owner: rtkd_core::api::ApiCaller,
    proposal: ProposalId,
    key: rtkd_core::ceremony::KeyAnswer,
) -> rtkd_core::Result<serde_json::Value> {
    let answer = rtkd_core::ceremony::ShellDecision {
        code: None,
        decline: false,
        key: Some(key),
        given: None,
    };
    context
        .clone()
        .decide_in_shell(owner, proposal, answer)
        .await
}

/// Have the installed custodian of `runtime` state that no agent reaches its person, or take that
/// back. The next maintenance round publishes it.
pub async fn agents_apart(runtime: &EndpointRuntime, apart: bool) {
    let custodian = SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_seed([83; 32]),
        rtk_crypto::KeyClass::Device,
    );
    let custodian_key = rtk_crypto::X25519Public::from_bytes([84; 32]);
    let endpoint = runtime.endpoint();
    endpoint
        .certify_custodian(
            custodian_key,
            custodian.verifying_key(),
            Vec::new(),
            rtk_types::CustodianClass::Sc2,
            [9; 32],
        )
        .await
        .unwrap();
    let word = apart.then(|| {
        Signed::sign(
            rtk_identity::AgentsApart {
                custodian: custodian_key,
            },
            &custodian,
        )
        .unwrap()
    });
    endpoint.state_agents_apart(word).await.unwrap();
}
