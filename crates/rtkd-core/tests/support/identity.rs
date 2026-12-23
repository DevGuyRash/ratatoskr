#![allow(dead_code)]
//! Shared steps of the identity lifecycle tests: new devices of the fixture's org, ceremony
//! confirmations, `enroll` steps and the outcomes they report.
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
            endpoint: f.address.clone(),
            ca: std::fs::read(broker.join("tls.der")).unwrap(),
            broker: rtk_sdk::local_broker::key(&broker).unwrap(),
            anchor,
            addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        })
        .unwrap(),
    )
    .unwrap();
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
    runtime.start_remote_broker(&f.address).await.unwrap();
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

/// The WebAuthn relying party the org's identity authority is configured with.
pub const RP_ID: &str = "example.org";
pub const ORIGIN: &str = "https://example.org";
/// Authenticator-data flags: user present, user verified.
pub const PRESENT: u8 = 0x01;
pub const VERIFIED: u8 = 0x04;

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

/// A passkey on a software authenticator: an ES256 key, as a platform authenticator holds it.
pub struct Passkey {
    pub key: rcgen::KeyPair,
    pub credential_id: Vec<u8>,
}

impl Passkey {
    pub fn new() -> Self {
        Passkey {
            key: rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
            credential_id: vec![0x5a; 32],
        }
    }

    /// Its public key in the COSE encoding the authenticator reports (CTAP2 canonical CBOR).
    pub fn cose_key(&self) -> Vec<u8> {
        let point = self.key.public_key_raw();
        [
            &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20][..],
            &point[1..33],
            &[0x22, 0x58, 0x20],
            &point[33..65],
        ]
        .concat()
    }

    /// The passkey as key material.
    pub fn material(&self) -> rtk_proto::KeyMaterial {
        rtk_proto::KeyMaterial::Passkey {
            credential_id: self.credential_id.clone(),
            cose_key: self.cose_key(),
        }
    }

    /// Its assertion over `challenge`, made at `origin` with authenticator-data `flags`.
    pub fn assert(
        &self,
        origin: &str,
        challenge: &[u8],
        flags: u8,
    ) -> rtk_proto::ControllerSignature {
        let authenticator_data = [
            rtk_crypto::sha256(RP_ID.as_bytes()).as_slice(),
            &[flags],
            &7u32.to_be_bytes(),
        ]
        .concat();
        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
            data_encoding::BASE64URL_NOPAD.encode(challenge)
        )
        .into_bytes();
        let signature = rcgen::SigningKey::sign(
            &self.key,
            &[
                authenticator_data.as_slice(),
                &rtk_crypto::sha256(&client_data_json),
            ]
            .concat(),
        )
        .unwrap();
        rtk_proto::ControllerSignature::WebAuthn {
            authenticator_data,
            client_data_json,
            signature,
        }
    }

    /// Its user-verified assertion, made at the relying party's origin, over the digest of
    /// `value` under `class`: how a passkey signs a domain-separated statement (§4.11).
    pub fn sign<T: serde::Serialize>(
        &self,
        class: rtk_crypto::StatementClass,
        value: &T,
    ) -> rtk_proto::ControllerSignature {
        let challenge = rtk_crypto::sha256(&rtk_crypto::signed_bytes(class, value).unwrap());
        self.assert(ORIGIN, &challenge, PRESENT | VERIFIED)
    }
}
