//! The shipped workers against a real custodian and a conforming platform (PRD §17.6, §7.11,
//! §25 E3). A member's `NotifyWorker` and a bridge's `BridgeServiceWorker` run as `rtkd run` and
//! `rtkd bridge` run them: the platform credential is a custodian handle created by the real
//! activation ceremony, every platform call is a bound use of it whose passport the endpoint's
//! execution cell signs, and the custodian child alone holds the value and reaches the platform.
//! The platform fake accepts a call only with the credential as its bearer, so a delivery is
//! proof that the credential was used where only the custodian can use it.
//!
//! The custodian is the real custodian role, a child process of this binary started by the
//! daemon's own supervisor. It declares custody class SC-2, as the role does on an installation
//! under separate service identities (PRD §17.5): a custodian holds a secret for an S2 use, which
//! every platform credential is, only at that class, and a user install earns SC-3 and refuses
//! them with `unsupported-for-recipient`.
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[path = "support/member_daemon.rs"]
mod member_daemon;
#[path = "../../rtk-bridges/tests/support/platform.rs"]
mod platform;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[path = "../../rtk-bridges/tests/support/world.rs"]
mod world;

use member_daemon::Daemon;
use rtk_api::{
    dto::{
        Committed, ConfirmRequest, DigestCadence, DigestChoice, NotifyAddRequest, NotifySpace,
        ProposalRequest, Rce, RegistrationRequest, Reply, SecretMetadataInput, SecretPutRequest,
    },
    ops,
};
// The support modules reach the bridges crate's platforms and descriptors by these names.
use rtk_bridges::{Platform, outbound::operation_descriptors};
use rtk_crypto::KeyStore;
use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision, Signed};
use rtk_secrets::policy::{ControllerGrant, ControllerGrantKind, UsePolicy};
use rtk_testkit::{
    TestCa,
    canary::{Canary, CanaryScanner},
    platform::{Platform as Fake, PlatformFake},
};
use rtk_types::{DurationMs, MraClass, Outcome, SecretHandleId, SpaceId, UseClass};
use rtkd_core::{
    custody::{CustodianPeer, NetworkProvision, PinnedDestination},
    process::ProcessRole,
    supervisor::{RestartPolicy, Supervisor, SupervisorPlan},
};
use std::{sync::Arc, time::Duration};

/// How long a worker, which visits its work every few seconds, may take to act.
const PATIENCE: Duration = Duration::from_secs(150);

/// Poll `condition` until it holds, naming what was awaited if it never does. The workers visit
/// their work every few seconds, so a chain of them takes a while.
async fn awaited<F, Fut>(what: &str, mut condition: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while !condition().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// A conforming Slack on a loopback origin, answering only the bearer it was given.
struct Platform_ {
    fake: PlatformFake,
    token: Vec<u8>,
}
impl Platform_ {
    async fn start(ca: &TestCa) -> Self {
        let token: Vec<u8> = {
            let mut bytes = [0u8; 24];
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
            format!("xoxb-{}", data_encoding::HEXLOWER.encode(&bytes)).into_bytes()
        };
        let fake = PlatformFake::start(
            ca,
            Fake::Slack,
            zeroize::Zeroizing::new(b"signing-key-the-custodian-never-sees".to_vec()),
            zeroize::Zeroizing::new(token.clone()),
        )
        .await;
        Self { fake, token }
    }
    fn texts(&self) -> Vec<String> {
        self.fake
            .posts()
            .iter()
            .map(|post| {
                serde_json::from_slice::<serde_json::Value>(&post.body).unwrap()["text"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }
    /// The channels the posts went to, in order.
    fn channels(&self) -> Vec<String> {
        self.fake
            .posts()
            .iter()
            .map(|post| {
                serde_json::from_slice::<serde_json::Value>(&post.body).unwrap()["channel"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }
}

/// The real custodian role of a member's daemon: a child process of the real `rtkd` binary, its
/// network pinned to the platform and nothing else.
struct Custody {
    supervisor: Option<Supervisor>,
    peer: CustodianPeer,
}
impl Custody {
    async fn start(state: &std::path::Path, ca: &TestCa, platform: &Platform_) -> Self {
        std::fs::write(
            state.join("custodian-network.rce"),
            rtk_codec::to_vec(&NetworkProvision {
                ca: ca.cert_der().to_vec(),
                destinations: vec![PinnedDestination {
                    origin: platform.fake.url(),
                    addresses: vec!["127.0.0.1".parse().unwrap()],
                    spki: platform.fake.spki(),
                }],
                postgres: None,
            })
            .unwrap(),
        )
        .unwrap();
        let binary = std::env::current_exe().unwrap();
        let supervisor = Supervisor::start_in(
            SupervisorPlan::user(binary),
            RestartPolicy {
                start_timeout: Duration::from_secs(60),
                ..Default::default()
            },
            Arc::new(rtk_env::SystemClock),
            state.to_owned(),
        )
        .unwrap();
        let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
        role.wait_running().await.unwrap();
        let peer = CustodianPeer(role);
        peer.describe().await.unwrap();
        Self {
            supervisor: Some(supervisor),
            peer,
        }
    }
    async fn stop(mut self) {
        self.supervisor.take().unwrap().shutdown().await.unwrap();
    }
}

/// The controller keys the test world gives `principal`, as the world makes them.
fn controller_key(principal: rtk_types::PrincipalId) -> rtk_crypto::SigningKey {
    let mut rng = rtk_crypto::SeededRng::from_seed(rtk_crypto::sha256(principal.as_bytes()));
    rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Controller)
}

/// Import `value` as a credential whose uses are these operations of the bridge-platform adapter,
/// aimed at `platform` and nowhere else, through the daemon's own import and activation
/// ceremony: the value goes straight to the custodian, a separately enrolled second device of the
/// same principal confirms what it shows, and the controller signs the pass-through grants.
async fn credential(
    daemon: &Daemon,
    member: &sdk::Member,
    second: &sdk::Member,
    solo: SpaceId,
    platform: &Platform_,
    operations: &[&str],
) -> SecretHandleId {
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    let golden: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let mut metadata = golden["secret.put"]["metadata"].clone();
    metadata["space"] = serde_json::json!(solo);
    metadata["recipients"] = serde_json::json!([member.principal]);
    metadata["display_name"] = "slack bot token".into();
    metadata["origin"] = "import".into();
    metadata["value_len"] = platform.token.len().into();
    metadata["declared_entropy_bits"] = 160.into();
    let pin = |value: &str| serde_json::json!({"kind": "enumeration", "values": [value]});
    metadata["policy"]["bound_uses"] = operations
        .iter()
        .map(|operation| {
            serde_json::json!({
                "adapter": "bridge-platform",
                "operation": operation,
                "parameters": {
                    "platform": pin("slack"),
                    "account": pin("team"),
                    "gateway": pin(&platform.fake.url()),
                    "gateway_pin": pin(&data_encoding::HEXLOWER.encode(&platform.fake.spki())),
                },
                "charged": false,
                "twin": null,
                "destination": {"kind": "origin", "origin": platform.fake.url()},
                "rate": {"uses": 600, "per": 60_000},
            })
        })
        .collect::<Vec<_>>()
        .into();
    metadata["policy"]["budget"] = serde_json::json!({"mode": "none"});
    metadata["policy"]["acknowledgments"] = serde_json::json!(["acknowledged: reveal-equivalent"]);
    metadata["policy"]["require_charged"] = false.into();
    metadata["policy"]["q_l"] = 16.into();
    metadata["policy"]["expiry"] = serde_json::json!(
        rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_mins(20))
    );
    let metadata: SecretMetadataInput = serde_json::from_value(metadata).unwrap();
    let Reply::Completed { result: plan } = daemon
        .call::<ops::SecretPut>(&SecretPutRequest {
            source: Default::default(),
            metadata,
        })
        .await
        .reply
    else {
        panic!("the import plan");
    };
    // The value goes from here straight to the custodian's ingest socket, as the CLI sends it.
    let token = zeroize::Zeroizing::new(
        std::fs::read_to_string(
            std::path::Path::new(&plan.custodian_socket).with_extension("token"),
        )
        .unwrap(),
    );
    let stream = tokio::net::UnixStream::connect(&plan.custodian_socket)
        .await
        .unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        connection.await.unwrap();
    }));
    let response = sender
        .send_request(
            http::Request::builder()
                .method("PUT")
                .uri(format!("/v1/imports/{}", plan.request))
                .header("host", "localhost")
                .header("authorization", token.as_str())
                .body(Full::new(bytes::Bytes::copy_from_slice(&platform.token)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let answer = response.into_body().collect().await.unwrap().to_bytes();
    let answer: rtk_custodian::protocol::IngestAnswer = serde_json::from_slice(&answer).unwrap();
    assert!(
        matches!(
            answer,
            rtk_custodian::protocol::IngestAnswer::PendingActivation { .. }
        ),
        "{answer:?}"
    );
    drop((sender, driver));
    // Activation is a ceremony on a device that is not this one.
    let Reply::Completed { result } = daemon
        .call::<ops::ProposalGet>(&ProposalRequest {
            proposal: plan.proposal.unwrap(),
        })
        .await
        .reply
    else {
        panic!("the activation proposal");
    };
    let proposal = result.proposal.decode().unwrap();
    let policy: UsePolicy = rtk_codec::from_slice(&proposal.decision).unwrap();
    let controller = controller_key(member.principal);
    let grants: Vec<Signed<ControllerGrant>> = policy
        .uses
        .iter()
        .filter(|clause| clause.class == UseClass::Mediated(MraClass::Mra4))
        .map(|clause| {
            Signed::sign(
                ControllerGrant {
                    kind: ControllerGrantKind::PassThrough,
                    creator: policy.creator,
                    handle: policy.handle,
                    generation: policy.generation,
                    recipient: policy.creator,
                    destination: clause.destination.clone(),
                    use_name: clause.name.clone(),
                    expires: policy.expires,
                    acknowledgment: "acknowledged: reveal-equivalent".into(),
                },
                &controller,
            )
            .unwrap()
        })
        .collect();
    let (_, digest) = rtkd_core::ops::secret::render_activation(&proposal, &grants).unwrap();
    let device = second
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: digest,
            channel: CeremonyChannel::SeparateDevice,
            device: second.device,
            confirmed_at: member.endpoint.now(),
        },
        &device,
    )
    .unwrap();
    let confirmed: Committed = match daemon
        .call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: grants
                .iter()
                .map(|grant| Rce::new(grant).unwrap())
                .collect(),
            proposal: proposal.id,
            confirmation: Some(Rce::new(&confirmation).unwrap()),
        })
        .await
        .reply
    {
        Reply::Completed { result } => result,
        reply => panic!("activation: {reply:?}"),
    };
    let _ = confirmed;
    policy.handle
}

/// Search the member's stored state for the credential's value.
fn assert_value_nowhere(platform: &Platform_, roots: &[&std::path::Path]) {
    let scanner = CanaryScanner::new([Canary::new(platform.token.clone()).unwrap()]).unwrap();
    fn walk(scanner: &CanaryScanner, path: &std::path::Path, files: &mut usize) {
        for entry in std::fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
            if kind.is_dir() {
                walk(scanner, &path, files);
            } else if kind.is_file() {
                *files += 1;
                assert!(
                    scanner.scan_file(&path).unwrap().is_empty(),
                    "the credential's value reached {}",
                    path.display()
                );
            }
        }
    }
    let mut files = 0;
    for root in roots {
        walk(&scanner, root, &mut files);
    }
    assert!(files > 3, "the scan covered the databases and the keys");
}

async fn a_notice_reaches_the_platform_only_through_the_custodian_and_carries_no_content() {
    let mut base = world::Base::build_for(Arc::new(rtk_env::SystemClock), Platform::Slack).await;
    let pki = &base.world.pki;
    let ca = TestCa::new();
    let platform = Platform_::start(&ca).await;
    let second = base.alice.link_device(pki, 9401).await;
    let state = tempfile::tempdir().unwrap();
    let custody = Custody::start(state.path(), &ca, &platform).await;
    let daemon = Daemon::start_in(
        &base,
        &base.alice,
        base.a.clone(),
        state.path().to_owned(),
        Some(custody.peer.clone()),
        None,
    )
    .await;
    let runtime = daemon.context.endpoint().unwrap();
    let (solo, _) = runtime.ensure_solo().await.unwrap();
    runtime.publish_space(solo).await.unwrap();
    let handle = credential(&daemon, &base.alice, &second, solo, &platform, &["notify"]).await;

    // Alice registers notify for the space; Bob's message is activity she is told of.
    let registration = match daemon
        .call::<ops::NotifyAdd>(&NotifyAddRequest {
            platform: rtk_api::dto::Platform::Slack,
            destinations: vec![NotifySpace {
                space: base.space,
                space_alias: "team room".into(),
            }],
            mentions: false,
            replies: false,
            sender_alias: false,
            choice: DigestChoice::EveryMessage,
            cadence: DigestCadence::Immediate,
            credential: Some(handle),
            target: "C-ops".into(),
        })
        .await
        .reply
    {
        Reply::Completed { result } => result,
        reply => panic!("notify registration: {reply:?}"),
    };
    let worker =
        rtkd_core::notify_worker::NotifyWorker::start(daemon.context.clone(), custody.peer.clone());
    // Bob's endpoint will not send into a space whose declared destinations grew until he has
    // confirmed it (PRD §4.3); Alice's notify registration is such a destination.
    sdk::eventually(&base.bob.endpoint, || async {
        base.bob
            .endpoint
            .membership_changes(base.space)
            .await
            .is_ok_and(|changes| changes.proposal.is_some())
    })
    .await;
    world::acknowledge_pending(&base.bob, base.space).await;
    bob_says(&base, None, "the launch code is swordfish").await;
    awaited("the notice at the platform", || async {
        !platform.texts().is_empty()
    })
    .await;
    let posts = platform.texts();
    assert_eq!(posts.len(), 1);
    // A notice is the closed schema: an event, the recipient's own alias for the space, a count
    // bucket and a locator. Nothing of Bob's message, or of Bob.
    let notice: serde_json::Value = serde_json::from_str(&posts[0]).unwrap();
    assert_eq!(notice["event"], "new-message");
    assert_eq!(notice["space_alias"], "team room");
    assert_eq!(notice["count"], "1");
    assert!(
        notice["locator"]
            .as_str()
            .unwrap()
            .starts_with("ratatoskr:loc/")
    );
    assert!(posts[0].len() <= 512);
    assert!(!posts[0].contains("swordfish") && !posts[0].contains("launch"));
    assert_eq!(platform.channels(), ["C-ops"]);
    // The disclosure ledger recorded it before it was sent.
    let ledger = base
        .alice
        .endpoint
        .disclosures(solo, None, 16)
        .await
        .unwrap();
    assert_eq!(ledger.len(), 1);
    // The credential is not in anything the member's endpoint stores.
    assert_value_nowhere(&platform, &[state.path(), base.alice.db.parent().unwrap()]);
    // Removing the registration ends the notices.
    daemon
        .call::<ops::NotifyRemove>(&RegistrationRequest {
            registration: registration.registration,
        })
        .await;
    bob_says(&base, None, "after the removal").await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(platform.texts().len(), 1, "no notice after the removal");
    worker.shutdown().await;
    daemon.close().await;
    custody.stop().await;
    let _ = Outcome::Failed;
}

/// Bob says `text` in the shared space, as any member does, whether or not a bridge is in it. He
/// allows it to be cross-posted to the bridge's platform, which a message does only when its
/// sender says so (PRD §13.4).
async fn bob_says(
    base: &world::Base,
    daemon: Option<&Daemon>,
    text: &str,
) -> rtk_types::MessageRef {
    let thread = base
        .bob
        .endpoint
        .space_info(base.space)
        .await
        .unwrap()
        .main_thread;
    let mut compose = rtk_sdk::Compose::new(
        base.space,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy = rtk_proto::DerivativePolicy {
        cross_post: rtk_proto::DerivativeValue::Allow,
        bridge_platforms: std::collections::BTreeSet::from([Platform::Slack.name().to_owned()]),
        ..Default::default()
    };
    let sent = base.bob.endpoint.send(compose).await.unwrap();
    // The bridge's declaration can reach Bob's endpoint after he composed: it grows the space's
    // declared destinations, and his endpoint then pauses the send until he confirms the growth
    // in a ceremony (PRD §4.3 pre-send rule), which he does through his own daemon.
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while base
        .b
        .wait_accepted(sent, Duration::from_secs(10))
        .await
        .is_err()
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "Bob's message was never accepted"
        );
        if let Some(daemon) = daemon
            && let Ok(proposal) = base
                .bob
                .endpoint
                .propose_egress_acknowledgment(base.space)
                .await
        {
            confirm(daemon, &base.bob, proposal).await;
        }
    }
    base.bob.endpoint.sent_ref(sent).await.unwrap()
}

fn completed<T: std::fmt::Debug>(reply: Reply<T>) -> T {
    match reply {
        Reply::Completed { result } => result,
        reply => panic!("expected completed, got {reply:?}"),
    }
}

/// Alice's human attaches `bridge` to `space` through her daemon, the way a member does: the
/// daemon asks the space, her enrolled device confirms what it shows, and the daemon attaches.
async fn attach(
    daemon: &Daemon,
    alice: &sdk::Member,
    space: SpaceId,
    bridge: rtk_types::PrincipalId,
) -> rtk_api::dto::BridgeView {
    let request = rtk_api::dto::BridgeAttachRequest {
        space,
        principal: bridge,
        platform: rtk_api::dto::Platform::Slack,
        mode: rtk_proto::BridgeMode::Mirror,
        operator: world::OPERATOR.into(),
        infrastructure: "Acme Cloud".into(),
        stance: Platform::Slack.outbound_kind().default_stance(),
        approval: None,
    };
    let Reply::Reported {
        outcome: Outcome::CeremonyRequired,
        proposal_id: Some(proposal),
        ..
    } = daemon.call::<ops::BridgeAttach>(&request).await.reply
    else {
        panic!("the space's approval is a ceremony");
    };
    let held = completed(
        daemon
            .call::<ops::ProposalGet>(&ProposalRequest { proposal })
            .await
            .reply,
    )
    .proposal
    .decode()
    .unwrap();
    let rendered = alice.endpoint.render_proposal(&held).unwrap();
    assert!(
        rendered
            .text
            .contains("Approves future deliveries matching")
    );
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: held.id,
            class: held.class,
            decision: CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: CeremonyChannel::SeparateDevice,
            device: alice.device,
            confirmed_at: alice.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    let _: Committed = completed(
        daemon
            .call::<ops::Confirm>(&ConfirmRequest {
                secret_grants: Vec::new(),
                proposal,
                confirmation: Some(Rce::new(&confirmation).unwrap()),
            })
            .await
            .reply,
    );
    // The approval is sequenced and returns to Alice's endpoint before it can attach anything.
    world::until(&alice.endpoint, || async {
        match daemon
            .call::<ops::BridgeAttach>(&rtk_api::dto::BridgeAttachRequest {
                approval: Some(proposal),
                ..request.clone()
            })
            .await
            .reply
        {
            Reply::Completed { result } => Some(result),
            _ => None,
        }
    })
    .await
}

/// `member` confirms `proposal` in a ceremony on a separated device, through their daemon.
async fn confirm(daemon: &Daemon, member: &sdk::Member, proposal: rtk_types::ProposalId) {
    let rendered = member.endpoint.proposal(proposal).await.unwrap();
    let key = member
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal,
            class: rendered.proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: CeremonyChannel::SeparateDevice,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    let _ = daemon
        .call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: Vec::new(),
            proposal,
            confirmation: Some(Rce::new(&confirmation).unwrap()),
        })
        .await;
}

/// The operator's provisioning space: Carol creates it, admits the bridge, and grants the bridge
/// `secret:create` and `secret:use` there, as she would any member (PRD §12.1).
async fn operator_space(base: &world::Base) -> SpaceId {
    let pki = &base.world.pki;
    let space = base
        .carol
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    base.world.publish(&base.carol, &base.c, space).await;
    base.world
        .join(&base.carol, &base.c, &base.member, space)
        .await;
    let mut rights = base
        .carol
        .endpoint
        .authority_view(space, base.member.principal)
        .await
        .unwrap()
        .rights;
    for right in ["secret:create", "secret:use"] {
        rights.insert(rtk_policy::Right::new(right).unwrap());
    }
    let granted = base
        .carol
        .endpoint
        .publish_authority(
            space,
            base.member.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    base.c.wait_accepted(granted, PATIENCE).await.unwrap();
    base.carol
        .endpoint
        .publish_managed_policy(&base.c, space)
        .await
        .unwrap();
    awaited("the bridge to hold the operator's grant", || async {
        base.member
            .endpoint
            .authority_view(space, base.member.principal)
            .await
            .is_ok_and(|view| view.rights == rights)
    })
    .await;
    space
}

async fn a_mirrored_post_and_its_deletion_reach_the_platform_only_through_the_bridges_custodian() {
    let mut base = world::Base::build_for(Arc::new(rtk_env::SystemClock), Platform::Slack).await;
    let pki = &base.world.pki;
    let ca = TestCa::new();
    let platform = Platform_::start(&ca).await;
    let space = base.space;
    let bridge = base.member.principal;

    // The bridge process: its own endpoint, its own custodian, the operator's provisioning.
    let second = base.member.link_device(pki, 9501).await;
    let state = tempfile::tempdir().unwrap();
    let custody = Custody::start(state.path(), &ca, &platform).await;
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let machine_key =
        rtk_crypto::MachineKey::load_or_create(&state.path().join("machine.key")).unwrap();
    let keys = Arc::new(
        rtk_crypto::FileKeyStore::create(
            &state.path().join("keys.rce"),
            rtk_crypto::Unlock::MachineKey(&machine_key),
            Default::default(),
            &machine,
        )
        .unwrap(),
    );
    let bridge_daemon = Daemon::start_in(
        &base,
        &base.member,
        base.m.clone(),
        state.path().to_owned(),
        Some(custody.peer.clone()),
        Some(keys),
    )
    .await;
    // The bridge's operator, Carol here, provisions its platform credential (PRD §17.3, §17.5,
    // §12.1). In a space she administers she admits the bridge and grants it, by an ordinary role
    // grant, only the rights to import and use a secret; the bridge's custodian holds the value and
    // the bridge process holds only the handle. This assembly seals a secret only to its
    // importer's own custodian (secret.put refuses other recipients), so the bridge imports the
    // value she hands it, under her grant.
    let provisioning = operator_space(&base).await;
    let handle = credential(
        &bridge_daemon,
        &base.member,
        &second,
        provisioning,
        &platform,
        &["send", "receive", "upload", "download"],
    )
    .await;
    let service = rtkd_core::bridge_role::BridgeServiceWorker::start(
        bridge_daemon.context.clone(),
        custody.peer.clone(),
        rtkd_core::bridge_role::Role {
            platform: rtkd_core::process::BridgePlatform::Slack,
            config: rtkd_core::bridge_role::BridgeConfig {
                operator: world::OPERATOR.into(),
                spaces: vec![space],
                workspace: "team".into(),
                target: "C-mirror".into(),
                credential: handle,
                private_repository: false,
            },
        },
    )
    .unwrap();

    // Alice attaches it; her daemon's worker admits it and announces it; Bob's daemon publishes
    // the opt-in his own manifest makes.
    let alice = Daemon::start(&base).await;
    let alice_worker = rtkd_core::bridge_worker::BridgeWorker::start(alice.context.clone());
    let bob = Daemon::start_for(&base, &base.bob, base.b.clone()).await;
    let bob_worker = rtkd_core::bridge_worker::BridgeWorker::start(bob.context.clone());
    let view = attach(&alice, &base.alice, space, bridge).await;
    // The bridge's worker answers the invitation, Alice's worker admits it, and it joins.
    awaited("the bridge to join the space", || async {
        base.member
            .endpoint
            .space_info(space)
            .await
            .is_ok_and(|info| info.members.contains(&bridge))
    })
    .await;
    world::acknowledge_growth(&base.bob, space, bridge).await;
    // Alice's worker announces it; the bridge's worker adopts it and declares itself.
    awaited("the bridge to be a declared recipient", || async {
        completed(
            alice
                .call::<ops::SpaceInventory>(&rtk_api::dto::SpaceRequest { space })
                .await
                .reply,
        )
        .declared_destinations
        .contains("via mirror bridge")
    })
    .await;
    // Bob's worker publishes the opt-in his own manifest makes, and the bridge holds it.
    awaited("Bob's opt-in at the bridge", || async {
        base.member
            .endpoint
            .consent_projections(space, [base.bob.principal].into())
            .await
            .ok()
            .and_then(|projections| {
                projections
                    .fresh(
                        base.bob.principal,
                        space,
                        base.member.endpoint.now(),
                        rtk_types::defaults::CONSENT_FRESHNESS,
                    )
                    .map(|projection| projection.bridge_attachments.contains(&view.registration))
            })
            .unwrap_or(false)
    })
    .await;

    // Bob speaks; the bridge's worker mirrors it through its custodian to the platform. The
    // bridge's declaration made the space's declared recipients grow, which he confirms first.
    // Bob's endpoint must have seen the bridge's declaration before his confirmation covers it;
    // a confirmation given earlier leaves the send paused (PRD §4.3 pre-send rule).
    awaited("Bob's endpoint to see the destinations grow", || async {
        base.bob
            .endpoint
            .egress_growth(space)
            .await
            .is_ok_and(|growth| !growth.is_empty())
    })
    .await;
    world::acknowledge_pending(&base.bob, space).await;
    let message = bob_says(&base, Some(&bob), "hello from the other side").await;
    awaited("the post at the platform", || async {
        platform
            .texts()
            .contains(&"hello from the other side".to_owned())
    })
    .await;
    assert_eq!(platform.channels(), ["C-mirror"]);
    // The bridge's ledger recorded the disclosure before the post.
    let carrier = std::fs::read_to_string(state.path().join("bridge-role/carrier")).unwrap();
    let ledger = base
        .member
        .endpoint
        .disclosures(carrier.trim().parse().unwrap(), None, 16)
        .await
        .unwrap();
    assert_eq!(ledger.len(), 1);

    // Alice, who holds the space's burn right, burns it; the worker asks the platform to delete
    // the post it made.
    let request = std::sync::Mutex::new(None);
    awaited("Alice to hold Bob's message", || async {
        let asked = base.alice.endpoint.request_burn(message).await;
        let asked = asked.ok();
        let held = asked.is_some();
        *request.lock().unwrap() = asked;
        held
    })
    .await;
    let request = request.lock().unwrap().take().unwrap();
    base.a.burn(request).await.unwrap();
    awaited("the platform to be asked to delete the post", || async {
        platform.fake.posts().iter().all(|post| post.deleted)
    })
    .await;

    // Detaching is an authority event: nothing more is posted.
    let _: Committed = completed(
        alice
            .call::<ops::BridgeDetach>(&RegistrationRequest {
                registration: view.registration,
            })
            .await
            .reply,
    );
    bob_says(&base, Some(&bob), "after the detach").await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(platform.texts().len(), 1, "nothing is posted after detach");
    assert_value_nowhere(&platform, &[state.path(), base.member.db.parent().unwrap()]);
    alice_worker.shutdown().await;
    bob_worker.shutdown().await;
    service.shutdown().await;
    bridge_daemon.close().await;
    alice.close().await;
    bob.close().await;
    custody.stop().await;
}

/// This binary is its own custodian child: the supervisor starts the role by running it again
/// with the role's name. The installation it stands for brings the release evidence that earns
/// SC-2: the key-transparency digest binding and a passing reproducible harness.
fn child(role: ProcessRole) {
    let bootstrap = rtkd_core::supervisor::read_child_bootstrap(role).expect("bootstrap");
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(rtkd_core::supervisor::run_child(bootstrap, |context| {
            rtkd_core::custody::run_declared(
                context,
                rtk_secrets::custody::Conformance {
                    claimed: rtk_types::CustodianClass::Sc2,
                    kt_digest_bound: true,
                    reproducible_harness_pass: true,
                    ..rtkd_core::custody::user_install()
                },
            )
        }))
        .expect("custodian role");
}

/// One test of this harness-free binary: its name and the journey it runs.
type Test = (
    &'static str,
    fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Ok(role) = ProcessRole::parse(&args) {
        return child(role);
    }
    let filters: Vec<&String> = args.iter().filter(|arg| !arg.starts_with('-')).collect();
    let tests: [Test; 2] = [
        (
            "a_notice_reaches_the_platform_only_through_the_custodian_and_carries_no_content",
            || {
                Box::pin(
                    a_notice_reaches_the_platform_only_through_the_custodian_and_carries_no_content(
                    ),
                )
            },
        ),
        (
            "a_mirrored_post_and_its_deletion_reach_the_platform_only_through_the_bridges_custodian",
            || {
                Box::pin(a_mirrored_post_and_its_deletion_reach_the_platform_only_through_the_bridges_custodian())
            },
        ),
    ];
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let mut failed = 0;
    for (name, test) in tests {
        if !filters.is_empty() && !filters.iter().any(|filter| name.contains(filter.as_str())) {
            continue;
        }
        println!("test {name} ...");
        // A test that panics fails alone; the next still runs.
        if runtime
            .block_on(async { tokio::spawn(test()).await })
            .is_err()
        {
            println!("test {name} ... FAILED");
            failed += 1;
        } else {
            println!("test {name} ... ok");
        }
    }
    println!("test result: {}", if failed == 0 { "ok" } else { "FAILED" });
    std::process::exit(i32::from(failed != 0));
}
