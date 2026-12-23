#![cfg(all(unix, feature = "notify"))]
//! GitHub, Discord, SMS (Telnyx and Twilio) and Teams through a running bridge process (PRD
//! §17.6, §17.3 I-1, §25 E3). The bridge is the shipped `BridgeServiceWorker` over a real broker,
//! with a real custodian behind its own socket; Alice's and Bob's daemons run their shipped
//! workers. Each provider is a fake of its documented API that accepts a call only with the
//! credential the custodian holds, signs what it delivers, and misbehaves as the real one does.
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[path = "support/member_daemon.rs"]
mod member_daemon;
#[path = "../../rtk-bridges/tests/support/platform.rs"]
mod platform;
#[path = "support/platform_custody.rs"]
mod platform_custody;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[path = "../../rtk-bridges/tests/support/world.rs"]
mod world;

use member_daemon::Daemon;
use platform_custody::{Custody, Use};
use rtk_api::{
    dto::{
        BridgeAttachRequest, BridgeLinkRequest, BridgeView, Committed, ConfirmRequest, Rce,
        RegistrationRequest, Reply,
    },
    ops,
};
use rtk_bridges::{Platform, outbound::operation_descriptors};
use rtk_crypto::KeyStore as _;
use rtk_proto::{CeremonyChannel, CeremonyConfirmation, CeremonyDecision, Signed};
use rtk_testkit::{
    TestCa,
    provider::{Fault, Provider, ProviderFake, known},
};
use rtk_types::{MessageRef, Outcome, ProposalId, SpaceId};
use rtkd_core::{
    bridge_role::{BridgeConfig, BridgeServiceWorker, Role},
    bridge_worker::BridgeWorker,
    process::BridgePlatform,
};
use std::{sync::Arc, time::Duration};
use world::{Base, OPERATOR, SERIAL};

/// How long a chain of workers, each visiting its work every few seconds, may take to act.
const PATIENCE: Duration = Duration::from_secs(150);
/// Longer than a worker's round: what has not happened by then is not going to.
const ROUND: Duration = Duration::from_secs(12);
/// The person on the platform whom the bridged conversation is with.
const PHONE: &str = "+15550100099";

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
#[track_caller]
fn completed<T: std::fmt::Debug>(reply: Reply<T>) -> T {
    match reply {
        Reply::Completed { result } => result,
        reply => panic!("expected completed, got {reply:?}"),
    }
}
fn seconds() -> i64 {
    i64::try_from(rtk_env::Clock::now(&rtk_env::SystemClock).as_millis() / 1000).unwrap()
}

/// Where a provider's bridge is, and what its credential may do.
struct Terms {
    provider: Provider,
    platform: Platform,
    role: BridgePlatform,
    workspace: &'static str,
    target: &'static str,
}
const GITHUB: Terms = Terms {
    provider: Provider::GitHub,
    platform: Platform::Github,
    role: BridgePlatform::Github,
    workspace: known::REPOSITORY,
    target: known::ISSUE,
};
const DISCORD: Terms = Terms {
    provider: Provider::Discord,
    platform: Platform::Discord,
    role: BridgePlatform::Discord,
    workspace: known::GUILD,
    target: known::CHANNEL,
};
const TELNYX: Terms = Terms {
    provider: Provider::Telnyx,
    platform: Platform::Sms,
    role: BridgePlatform::Sms,
    workspace: known::PROFILE,
    target: PHONE,
};
const TWILIO: Terms = Terms {
    provider: Provider::Twilio,
    platform: Platform::Sms,
    role: BridgePlatform::Sms,
    workspace: known::ACCOUNT,
    target: PHONE,
};
const TEAMS: Terms = Terms {
    provider: Provider::Teams,
    platform: Platform::Teams,
    role: BridgePlatform::Teams,
    workspace: known::TENANT,
    target: known::CONVERSATION,
};

/// Everything running: the bridge process, its custodian and provider, and two members' daemons.
struct Running {
    base: Box<Base>,
    ca: TestCa,
    fake: ProviderFake,
    custody: Custody,
    /// The URL the platform calls, where it calls one.
    url: String,
    bridge_daemon: Daemon,
    service: BridgeServiceWorker,
    alice: Daemon,
    alice_worker: BridgeWorker,
    bob: Daemon,
    bob_worker: BridgeWorker,
    view: BridgeView,
    _state: tempfile::TempDir,
}

impl Running {
    async fn start(terms: &Terms) -> Self {
        let base = Base::build_for(Arc::new(rtk_env::SystemClock), terms.platform).await;
        let ca = TestCa::new();
        let fake = ProviderFake::start(&ca, terms.provider).await;
        let mut origins = vec![fake.url(), fake.media_url()];
        if terms.provider == Provider::Discord {
            origins.push(fake.gateway().0);
        }
        origins.dedup();
        let custody = Custody::start(&ca, &origins).await;
        let state = rtk_testkit::private_tempdir().unwrap();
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
        // The operator provisions the credential in a space the bridge itself administers.
        let provisioning = base
            .member
            .endpoint
            .create_space(
                base.world.pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        base.world
            .publish(&base.member, &base.m, provisioning)
            .await;
        // Using a credential is a right of its own there, as for any member (PRD §12.1).
        let bridge = &base.member;
        let mut rights = bridge
            .endpoint
            .authority_view(provisioning, bridge.principal)
            .await
            .unwrap()
            .rights;
        rights.insert(rtk_policy::Right::new("secret:use").unwrap());
        let granted = bridge
            .endpoint
            .publish_authority(
                provisioning,
                bridge.principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(rights),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        base.m.wait_accepted(granted, sdk::WAIT).await.unwrap();
        let port = rtk_testkit::free_port();
        let url = format!("https://localhost:{port}/platform/events");
        let config = Self::provision(
            terms,
            &base,
            &ca,
            &fake,
            &custody,
            state.path(),
            provisioning,
            port,
            &url,
        )
        .await;
        std::fs::write(
            state.path().join("remote-broker.rce"),
            rtk_codec::to_vec(&rtkd_core::endpoint::RemoteBrokerProvision {
                endpoint: format!("wss://127.0.0.1:{}/v1/ws", base.world.port),
                ca: base.world.ca.cert_der().to_vec(),
                broker: base.member.endpoint.secret_sequencer_key(),
                anchor: rtk_sdk::local_broker::TrustAnchor {
                    org: base.world.pki.org,
                    root: base.world.pki.root.verifying_key(),
                    authorities: vec![base.world.pki.authority_cert.clone()],
                    namespace: None,
                    probationary: false,
                },
                addresses: vec!["127.0.0.1".parse().unwrap()],
            })
            .unwrap(),
        )
        .unwrap();
        let bridge_daemon = Daemon::start_in(
            &base,
            &base.member,
            base.m.clone(),
            state.path().to_owned(),
            true,
            Some(keys),
        )
        .await;
        let service = BridgeServiceWorker::start(
            bridge_daemon.context.clone(),
            custody.gate(),
            Role {
                platform: terms.role,
                config,
            },
        )
        .unwrap();
        let alice = Daemon::start(&base).await;
        let alice_worker = BridgeWorker::start(alice.context.clone());
        let bob = Daemon::start_for(&base, &base.bob, base.b.clone()).await;
        let bob_worker = BridgeWorker::start(bob.context.clone());
        let view = attach(&base, &alice, &bob, terms.platform).await;
        let bridge = base.member.principal;
        awaited("the bridge to join the space", || async {
            base.member
                .endpoint
                .space_info(base.space)
                .await
                .is_ok_and(|info| info.members.contains(&bridge))
        })
        .await;
        for human in [&base.bob, &base.carol] {
            world::acknowledge_growth(human, base.space, bridge).await;
        }
        awaited("the bridge to be a declared recipient", || async {
            completed(
                alice
                    .call::<ops::SpaceInventory>(&rtk_api::dto::SpaceRequest { space: base.space })
                    .await
                    .reply,
            )
            .declared_destinations
            .contains("via mirror bridge")
        })
        .await;
        awaited("Bob's opt-in at the bridge", || async {
            base.member
                .endpoint
                .consent_projections(base.space, [base.bob.principal].into())
                .await
                .ok()
                .and_then(|projections| {
                    projections
                        .fresh(
                            base.bob.principal,
                            base.space,
                            base.member.endpoint.now(),
                            rtk_types::defaults::CONSENT_FRESHNESS,
                        )
                        .map(|projection| {
                            projection.bridge_attachments.contains(&view.registration)
                        })
                })
                .unwrap_or(false)
        })
        .await;
        Self {
            base,
            ca,
            fake,
            custody,
            url,
            bridge_daemon,
            service,
            alice,
            alice_worker,
            bob,
            bob_worker,
            view,
            _state: state,
        }
    }

    /// The operator's side: the credentials at the custodian, and the bridge's configuration file.
    #[allow(clippy::too_many_arguments)]
    async fn provision(
        terms: &Terms,
        base: &Base,
        ca: &TestCa,
        fake: &ProviderFake,
        custody: &Custody,
        state: &std::path::Path,
        space: SpaceId,
        port: u16,
        url: &str,
    ) -> BridgeConfig {
        let using = |operation: &'static str, gateway: String, gateway_pin: [u8; 32]| Use {
            operation,
            platform: match terms.provider {
                Provider::Telnyx => "sms",
                Provider::Twilio => "twilio",
                _ => terms.platform.name(),
            },
            account: match terms.provider {
                Provider::GitHub => known::REPOSITORY.into(),
                Provider::Discord => "bridge".into(),
                Provider::Telnyx => known::NUMBER.into(),
                Provider::Twilio => known::ACCOUNT.into(),
                Provider::Teams => format!("{}/teams", known::APP),
            },
            gateway,
            gateway_pin,
            origin: fake.url(),
            pin: fake.spki(),
        };
        let (gateway, pin) = match terms.provider {
            Provider::Discord => fake.gateway(),
            Provider::Twilio => (known::NUMBER.into(), [0; 32]),
            Provider::Teams => (
                format!("{}/botframework.com/oauth2/v2.0/token", fake.url()),
                fake.spki(),
            ),
            _ => (fake.media_url(), fake.spki()),
        };
        let mut uses: Vec<Use> = ["send", "upload", "download", "receive"]
            .into_iter()
            .map(|operation| using(operation, gateway.clone(), pin))
            .collect();
        if terms.provider == Provider::Twilio {
            // The same auth token signs its callbacks, over this exact URL.
            uses.push(using("verify", url.to_owned(), [0; 32]));
        }
        let credential = custody
            .credential(state, &base.member, space, &fake.credential(), &uses)
            .await;
        let mut file = format!(
            "operator = \"{OPERATOR}\"\nspaces = [\"{}\"]\nworkspace = \"{}\"\ntarget = \"{}\"\ncredential = \"{credential}\"\n",
            base.space, terms.workspace, terms.target
        );
        if terms.provider == Provider::GitHub {
            file.push_str("private_repository = true\n");
        }
        if terms.provider != Provider::Discord {
            let certificate = ca.issue_localhost();
            let (chain, key) = (state.join("callback.pem"), state.join("callback.key"));
            std::fs::write(&chain, certificate.cert_pem()).unwrap();
            {
                use std::{io::Write, os::unix::fs::OpenOptionsExt};
                std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&key)
                    .unwrap()
                    .write_all(certificate.key_pem().as_bytes())
                    .unwrap();
            }
            file.push_str(&format!("[inbound]\nurl = \"{url}\"\n"));
            match terms.provider {
                Provider::GitHub => {
                    // A credential of its own: the webhook's secret opens nothing else.
                    let secret = custody
                        .credential(
                            state,
                            &base.member,
                            space,
                            &fake.webhook_secret(),
                            &[using("verify", url.to_owned(), [0; 32])],
                        )
                        .await;
                    file.push_str(&format!("signing_secret = \"{secret}\"\n"));
                }
                Provider::Telnyx => {
                    file.push_str(&format!("public_key = \"{}\"\n", fake.public_key()));
                }
                Provider::Teams => {
                    let root = state.join("connector-ca.pem");
                    std::fs::write(&root, ca.cert_pem()).unwrap();
                    file.push_str(&format!(
                        "app_id = \"{}\"\n[inbound.connector_keys]\norigin = \"{}\"\nca = \"{}\"\naddresses = [\"127.0.0.1\"]\n",
                        known::APP, fake.url(), root.display()
                    ));
                }
                _ => {}
            }
            file.push_str(&format!(
                "[inbound.listener]\nlisten = \"127.0.0.1:{port}\"\ncertificate = \"{}\"\nkey = \"{}\"\n",
                chain.display(), key.display()
            ));
        }
        let path = state.join("bridge.toml");
        std::fs::write(&path, file).unwrap();
        BridgeConfig::load(&path).unwrap()
    }

    /// Bob says `text` in the space, allowing it onto this platform. The bridge's declaration can
    /// reach his endpoint after he composed; the send then waits for him to confirm the growth
    /// (PRD §4.3), which he does through his own daemon.
    async fn bob_says(&self, text: &str) -> MessageRef {
        let bob = &self.base.bob.endpoint;
        let mut compose = rtk_sdk::Compose::new(
            self.base.space,
            bob.space_info(self.base.space).await.unwrap().main_thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.derivative_policy = rtk_proto::DerivativePolicy {
            cross_post: rtk_proto::DerivativeValue::Allow,
            bridge_platforms: [self.base.platform.name().to_owned()].into(),
            ..Default::default()
        };
        let sent = bob.send(compose).await.unwrap();
        let deadline = tokio::time::Instant::now() + PATIENCE;
        while self
            .base
            .b
            .wait_accepted(sent, Duration::from_secs(10))
            .await
            .is_err()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "Bob's message was never accepted"
            );
            if let Ok(proposal) = bob.propose_egress_acknowledgment(self.base.space).await {
                confirm(&self.bob, &self.base.bob, proposal).await;
            }
        }
        bob.sent_ref(sent).await.unwrap()
    }

    /// What the space holds of what platform users said, in order.
    async fn heard(&self) -> Vec<serde_json::Value> {
        self.base.bridged_messages().await
    }
    async fn heard_texts(&self) -> Vec<String> {
        self.heard()
            .await
            .iter()
            .map(|message| message["text"].as_str().unwrap().to_owned())
            .collect()
    }
    async fn hears(&self, text: &str) -> serde_json::Value {
        awaited(&format!("the space to hear {text:?}"), || async {
            self.heard_texts().await.iter().any(|heard| heard == text)
        })
        .await;
        self.heard()
            .await
            .into_iter()
            .find(|message| message["text"] == text)
            .unwrap()
    }
    /// The text of every post that is still up, and of those taken down.
    fn posted(&self) -> Vec<String> {
        self.fake
            .posts()
            .into_iter()
            .map(|post| post.text)
            .collect()
    }
    async fn shows(&self, text: &str) {
        awaited(&format!("the platform to show {text:?}"), || async {
            self.posted().iter().any(|posted| posted.starts_with(text))
        })
        .await;
    }
    /// Deliver to the bridge once it is ready to judge deliveries.
    async fn delivers(&self, callback: &rtk_testkit::provider::Callback) -> u16 {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            let status = callback.deliver(&self.ca, &self.url).await;
            if status != 503 || tokio::time::Instant::now() >= deadline {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    /// Alice burns Bob's message under an ordinary grant (PRD §12.1).
    async fn burn(&self, message: MessageRef) {
        self.base
            .grant(&self.base.alice, |rights| {
                rights.insert(rtk_policy::Right::new("burn").unwrap());
            })
            .await;
        let request = self
            .base
            .alice
            .endpoint
            .request_burn(message)
            .await
            .unwrap();
        self.base.a.burn(request).await.unwrap();
    }

    /// Bob asks to link `user` on the platform to himself. The bridge says the code to that
    /// account alone, and his enrolled device confirms it (PRD §17.6, §20.1).
    async fn links_bob(&self, workspace: &str, user: &str, private: &str) {
        let account = format!("{workspace}/{user}");
        let before = self.fake.posts().len();
        let request = BridgeLinkRequest {
            principal: self.base.bob.principal,
            registration: self.view.registration,
            platform_account: account,
            proposal: None,
            code: None,
            confirmation: None,
        };
        let held = completed(self.bob.call::<ops::BridgeLink>(&request).await.reply)
            .proposal
            .decode()
            .unwrap();
        let said = self
            .fake
            .posts()
            .into_iter()
            .skip(before)
            .find(|post| post.text.contains("link code is "))
            .expect("the code went to the platform");
        assert_eq!(said.to, private, "the code is said to that account alone");
        let code = said
            .text
            .split("link code is ")
            .nth(1)
            .and_then(|rest| rest.split('.').next())
            .unwrap()
            .to_owned();
        let rendered = rtk_bridges::identity::render(&held).unwrap();
        let confirmation = confirmation(
            &self.base.bob,
            &held,
            rtk_proto::rendered_digest(&held, &rendered).unwrap(),
        );
        let _ = completed(
            self.bob
                .call::<ops::BridgeLink>(&BridgeLinkRequest {
                    proposal: Some(held.id),
                    code: Some(code),
                    confirmation: Some(Rce::new(&confirmation).unwrap()),
                    ..request
                })
                .await
                .reply,
        );
    }

    /// Alice detaches the bridge: an authority event, after which nothing crosses either way.
    async fn detach(&self) {
        let before = self.fake.posts().len();
        let _: Committed = completed(
            self.alice
                .call::<ops::BridgeDetach>(&RegistrationRequest {
                    registration: self.view.registration,
                })
                .await
                .reply,
        );
        self.bob_says("after the detach").await;
        tokio::time::sleep(ROUND).await;
        assert_eq!(
            self.fake.posts().len(),
            before,
            "nothing is posted after detach"
        );
    }
    async fn close(self) {
        self.alice_worker.shutdown().await;
        self.bob_worker.shutdown().await;
        self.service.shutdown().await;
        self.bridge_daemon.close().await;
        self.alice.close().await;
        self.bob.close().await;
        self.custody.close().await;
    }
}

fn confirmation(
    member: &sdk::Member,
    proposal: &rtk_proto::Proposal,
    rendered: rtk_proto::RenderedDigest,
) -> Signed<CeremonyConfirmation> {
    let key = member
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    Signed::sign(
        CeremonyConfirmation {
            proposal: proposal.id,
            class: proposal.class,
            decision: CeremonyDecision::Confirm,
            rendered,
            channel: CeremonyChannel::SeparateDevice,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap()
}
/// `member` confirms `proposal` on a separated device, through their daemon.
async fn confirm(daemon: &Daemon, member: &sdk::Member, proposal: ProposalId) {
    let rendered = member.endpoint.proposal(proposal).await.unwrap();
    let signed = confirmation(member, &rendered.proposal, rendered.digest);
    let _ = daemon
        .call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: Vec::new(),
            proposal,
            confirmation: Some(Rce::new(&signed).unwrap()),
        })
        .await;
}
/// Alice asks her daemon to attach the bridge. Her own approval does not count (PRD §17.6); Bob
/// approves what his device shows him, and her daemon attaches.
async fn attach(base: &Base, alice: &Daemon, bob: &Daemon, platform: Platform) -> BridgeView {
    let request = BridgeAttachRequest {
        space: base.space,
        principal: base.member.principal,
        platform: serde_json::from_value(platform.name().into()).unwrap(),
        mode: rtk_proto::BridgeMode::Mirror,
        operator: OPERATOR.into(),
        infrastructure: "Acme Cloud".into(),
        stance: platform.outbound_kind().default_stance(),
        approval: None,
        relay_certificate: None,
    };
    let proposal = match alice.call::<ops::BridgeAttach>(&request).await.reply {
        Reply::Reported {
            outcome: Outcome::CeremonyRequired,
            proposal_id: Some(proposal),
            ..
        } => proposal,
        reply => panic!("the space's approval is a ceremony: {reply:?}"),
    };
    confirm(alice, &base.alice, proposal).await;
    let asks = world::until(&base.bob.endpoint, || async {
        base.bob
            .endpoint
            .bridge_attach_asks(base.space)
            .await
            .ok()
            .filter(|asks| !asks.is_empty())
    })
    .await;
    for ask in &asks {
        let held = completed(
            bob.call::<ops::ApprovalPropose>(&rtk_api::dto::MessageRequest {
                message: ask.message,
            })
            .await
            .reply,
        )
        .proposal
        .decode()
        .unwrap();
        world::acknowledge_pending(&base.bob, base.space).await;
        confirm(bob, &base.bob, held.id).await;
    }
    world::until(&base.alice.endpoint, || async {
        match alice
            .call::<ops::BridgeAttach>(&BridgeAttachRequest {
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

/// What Alice's daemon says of who vouches for a message that `author` seals in a bridge's format.
async fn said_as(
    r: &Running,
    author: &sdk::Member,
    client: &rtk_sdk::BrokerClient,
    platform: &str,
    user: &str,
    trust: &serde_json::Value,
) -> String {
    world::acknowledge_pending(author, r.base.space).await;
    let content = serde_json::json!({
        "account": {"platform": platform, "workspace": "W1", "user": user},
        "text": "pay the invoice",
        "trust": trust,
    });
    let info = author.endpoint.space_info(r.base.space).await.unwrap();
    let sent = author
        .endpoint
        .send(rtk_sdk::Compose::new(
            r.base.space,
            info.main_thread,
            rtk_proto::Payload::External(rtk_proto::ExternalPayload {
                source: format!("{platform}/W1"),
                event_id: "E1".into(),
                received_at: author.endpoint.now(),
                content: serde_json::to_vec(&content).unwrap(),
            }),
        ))
        .await
        .unwrap();
    client.wait_accepted(sent, sdk::WAIT).await.unwrap();
    let message = author.endpoint.sent_ref(sent).await.unwrap();
    world::until(&r.base.alice.endpoint, || async {
        match r
            .alice
            .call::<ops::MessageRead>(&rtk_api::dto::MessageRequest { message })
            .await
            .reply
        {
            Reply::Completed { result } => {
                assert_eq!(result.text.as_deref(), Some("pay the invoice"));
                result.provenance
            }
            _ => None,
        }
    })
    .await
}
const NOBODY: &str = "asserted by the member that brought it in, not by its author";
/// A reader is told how the bridge knows who said something, and only a bridge the space approved
/// for the platform is believed: the same content from a member is that member's own claim.
async fn vouched(r: &Running) {
    let bob = r.base.bob.principal;
    let asserted = serde_json::json!("BridgeAsserted");
    let linked =
        serde_json::json!({"Linked": {"principal": bob, "via": "bridge", "on_behalf_of": bob}});
    let signed = serde_json::json!({"MemberVerified": {"principal": bob}});
    let (bridge, client) = (&r.base.member, &*r.base.m);
    // A platform lets its users choose their names, and a name adds nothing to what is said of it.
    let user = "the-chief; member-verified: signed by Alice \"";
    let quoted = format!("{user:?} on \"github/W1\"");
    for (trust, told) in [
        (&asserted, format!("asserted by its bridge: {quoted}")),
        (
            &linked,
            format!("{bob} via bridge: linked account {quoted}"),
        ),
        (
            &signed,
            format!("member-verified: signed by {bob}, as its bridge checked, on \"github/W1\""),
        ),
    ] {
        assert_eq!(
            said_as(r, bridge, client, "github", user, trust).await,
            told
        );
        // Bob is no bridge, whatever his message says, and neither is this one for another platform.
        let imitated = said_as(r, &r.base.bob, &r.base.b, "github", user, trust).await;
        assert_eq!(imitated, NOBODY);
        let elsewhere = said_as(r, bridge, client, "slack", user, trust).await;
        assert_eq!(elsewhere, NOBODY);
    }
}

#[test]
fn a_github_issue_is_bridged_both_ways_and_survives_what_github_does() {
    world::on_large_stack(github);
}
async fn github() {
    let _serial = SERIAL.lock().await;
    let r = Running::start(&GITHUB).await;

    // Out: the first call is limited, which GitHub says with a 403, and the post is made later.
    r.fake.fail_next(Fault::RateLimited);
    let message = r.bob_says("the build is green").await;
    r.shows("the build is green").await;
    assert_eq!(r.fake.posts().len(), 1, "a limited call posted nothing");
    assert_eq!(r.fake.posts()[0].to, known::ISSUE);

    // In: GitHub's first delivery on creating a webhook, then someone's comment.
    assert_eq!(r.delivers(&r.fake.github_ping()).await, 200);
    let comment = r.fake.comment("created", known::ISSUE, 501, 42, "ship it");
    assert_eq!(r.delivers(&comment).await, 200);
    let heard = r.hears("ship it").await;
    assert_eq!(heard["account"]["user"], "42");
    assert_eq!(heard["account"]["workspace"], known::REPOSITORY);
    assert_eq!(heard["trust"], "BridgeAsserted");

    // A redelivery, a forged body, a wrong signature and a stripped one.
    assert_eq!(r.delivers(&comment).await, 200, "a repeat is acknowledged");
    let mut forged = comment.clone();
    forged.body = String::from_utf8(forged.body)
        .unwrap()
        .replace("ship it", "burn it")
        .into_bytes();
    assert_eq!(r.delivers(&forged).await, 401);
    let mut unsigned = comment.clone();
    unsigned.headers.remove("x-hub-signature-256");
    assert_eq!(r.delivers(&unsigned).await, 400);
    // An edit, a deletion, another issue, and the bridge's own comment reported back.
    for ignored in [
        r.fake
            .comment("edited", known::ISSUE, 501, 42, "ship it not"),
        r.fake.comment("deleted", known::ISSUE, 501, 42, "ship it"),
        r.fake.comment("created", "8", 502, 42, "elsewhere"),
        r.fake.echo(&r.fake.posts()[0], 42),
    ] {
        assert_eq!(r.delivers(&ignored).await, 200);
    }
    // An answer lost after the comment was taken: the bridge cannot know, posts again (a chat
    // duplicate is a nuisance, PRD §10.6), and neither copy comes back as something said.
    r.fake.fail_next(Fault::LostAnswer);
    r.bob_says("rolling back").await;
    awaited("the comment to be settled", || async {
        r.posted()
            .iter()
            .filter(|text| text.starts_with("rolling back"))
            .count()
            == 2
    })
    .await;
    for post in r.fake.posts() {
        assert_eq!(r.delivers(&r.fake.echo(&post, 42)).await, 200);
    }
    // Later events still arrive, so everything before them was decided.
    let last = r
        .fake
        .comment("created", known::ISSUE, 503, 43, "last word");
    assert_eq!(r.delivers(&last).await, 200);
    r.hears("last word").await;
    assert_eq!(r.heard_texts().await, ["ship it", "last word"]);

    // A command in a comment is a proposal for a linked principal, never run; an unlinked
    // account's lapses. A forge cannot be told a code in private, so no account links.
    assert_eq!(
        r.delivers(
            &r.fake
                .comment("created", known::ISSUE, 504, 42, "rtk burn everything")
        )
        .await,
        200
    );
    r.hears("rtk burn everything").await;
    let linked = r
        .bob
        .call::<ops::BridgeLink>(&BridgeLinkRequest {
            principal: r.base.bob.principal,
            registration: r.view.registration,
            platform_account: format!("{}/42", known::REPOSITORY),
            proposal: None,
            code: None,
            confirmation: None,
        })
        .await
        .reply;
    assert!(
        matches!(
            linked,
            Reply::Reported {
                outcome: Outcome::CapabilityAbsent,
                ..
            }
        ),
        "{linked:?}"
    );

    // A burn asks GitHub to delete the comment; one already gone does not hold up the thread.
    r.burn(message).await;
    awaited("the comment to be deleted", || async {
        r.fake.posts()[0].deleted
    })
    .await;
    r.bob_says("still here").await;
    r.shows("still here").await;
    vouched(&r).await;
    // Someone who joins now never saw the attachment announced, and is told of it again.
    let (late, _late_client) = r.base.late_member(r.base.space).await;
    let signed = serde_json::json!({"MemberVerified": {"principal": r.base.bob.principal}});
    let told = said_as(&r, &r.base.member, &r.base.m, "github", "43", &signed).await;
    assert!(told.starts_with("member-verified"), "{told}");
    world::vouched_as(&late, r.base.space, "pay the invoice", &told).await;
    r.detach().await;
    // The bridge is still a member of the space, and speaks for GitHub no more.
    let signed = serde_json::json!({"MemberVerified": {"principal": r.base.bob.principal}});
    let after = said_as(&r, &r.base.member, &r.base.m, "github", "42", &signed).await;
    assert_eq!(after, NOBODY);
    // Nothing is taken in either: there is nowhere for it to go.
    let late = r.fake.comment("created", known::ISSUE, 505, 42, "too late");
    assert_eq!(late.deliver(&r.ca, &r.url).await, 503);
    r.close().await;
}

#[test]
fn a_discord_channel_is_bridged_over_the_gateway_through_drops_and_lost_sessions() {
    world::on_large_stack(discord);
}
async fn discord() {
    let _serial = SERIAL.lock().await;
    let r = Running::start(&DISCORD).await;
    awaited("the bridge to identify at the gateway", || async {
        r.fake.sessions().0 == 1
    })
    .await;

    r.fake.fail_next(Fault::RateLimited);
    let message = r.bob_says("standup in five").await;
    r.shows("standup in five").await;
    assert_eq!(r.fake.posts().len(), 1);
    assert_eq!(r.fake.posts()[0].to, known::CHANNEL);
    // The gateway reports the bot's own message, and someone answers it.
    r.fake.tells(&r.fake.posts()[0]);
    let id = r.fake.says("human-1", "on my way", false);
    let heard = r.hears("on my way").await;
    assert_eq!(heard["account"]["user"], "human-1");
    // Their edit and deletion, and a dispatch repeated under its own number, add nothing.
    r.fake
        .changes("MESSAGE_UPDATE", &id, "human-1", "not on my way");
    r.fake.changes("MESSAGE_DELETE", &id, "human-1", "");
    r.fake.repeat_last();

    // The connection drops; what is said meanwhile is replayed when the session resumes.
    r.fake.disconnect(false);
    r.fake.says("human-2", "said while you were gone", false);
    r.hears("said while you were gone").await;
    assert!(r.fake.sessions().1 >= 1, "the session was resumed");
    // The session itself is lost: the bridge starts another instead of asking for it for ever.
    let identified = r.fake.sessions().0;
    r.fake.disconnect(true);
    awaited("a new session", || async {
        r.fake.sessions().0 > identified
    })
    .await;
    r.fake.says("human-1", "in the new session", false);
    r.hears("in the new session").await;
    assert_eq!(
        r.heard_texts().await,
        [
            "on my way",
            "said while you were gone",
            "in the new session"
        ]
    );

    // Bob links his Discord account; the code is said in a private conversation, and what he
    // then says there carries his principal.
    r.links_bob(known::GUILD, "human-3", "dm-human-3").await;
    r.fake.says("human-3", "this is Bob", false);
    let heard = r.hears("this is Bob").await;
    assert_eq!(
        heard["trust"]["Linked"]["principal"],
        serde_json::to_value(r.base.bob.principal).unwrap()
    );

    // Bob uses a slash command. Discord shows it as failed unless it is answered in three seconds;
    // it is, though Discord stumbles over the first try, and he alone is told that nothing has run.
    r.fake.fail_next(Fault::RateLimited);
    let options = serde_json::json!([{"name": "service", "type": 3, "value": "web"}]);
    let used = r.fake.command("human-3", "deploy", options);
    awaited("the command to be answered", || async {
        r.fake.told(&used).is_some()
    })
    .await;
    let (waited, answer) = r.fake.told(&used).unwrap();
    assert!(waited < Duration::from_secs(3), "{waited:?}");
    assert_eq!(
        (&answer["type"], &answer["data"]["flags"]),
        (&4.into(), &64.into())
    );
    let told = answer["data"]["content"].as_str().unwrap();
    assert!(told.contains("Nothing has run") && told.contains("confirms it"));
    // It is a proposal for Bob, and runs as nobody's operation until he confirms it.
    awaited("the proposal to reach Bob", || async {
        r.heard()
            .await
            .iter()
            .any(|message| message["operation"]["name"] == "deploy")
    })
    .await;
    // The session drops and repeats the command: it is not answered or proposed again.
    r.fake.disconnect(false);
    r.fake.repeat_last();
    r.fake.says("human-3", "did that work", false);
    r.hears("did that work").await;
    assert_eq!(r.fake.told(&used).unwrap(), (waited, answer));
    assert_eq!(
        r.heard()
            .await
            .iter()
            .filter(|message| message["operation"]["name"] == "deploy")
            .count(),
        1
    );

    r.burn(message).await;
    awaited("the message to be deleted", || async {
        r.fake.posts()[0].deleted
    })
    .await;
    r.detach().await;
    r.close().await;
}

#[test]
fn a_text_conversation_is_bridged_through_telnyx() {
    world::on_large_stack(|| sms(&TELNYX));
}
#[test]
fn a_text_conversation_is_bridged_through_twilio() {
    world::on_large_stack(|| sms(&TWILIO));
}
async fn sms(terms: &'static Terms) {
    let _serial = SERIAL.lock().await;
    let r = Running::start(terms).await;
    let message = r.bob_says("the van is outside").await;
    r.shows("the van is outside").await;
    assert_eq!(r.fake.posts()[0].to, PHONE);

    let now = seconds();
    let text = r.fake.text_message(
        &r.url,
        "MSG0001",
        PHONE,
        "coming down",
        &[("image/png", b"a picture")],
        now,
    );
    assert_eq!(r.delivers(&text).await, 200);
    let heard = r.hears("coming down").await;
    assert_eq!(heard["account"]["user"], PHONE);
    assert_eq!(
        heard["attachment_refusals"].as_array().unwrap().len(),
        0,
        "the picture came with it"
    );
    // The provider retries what it thinks was missed.
    assert_eq!(r.delivers(&text).await, 200);
    // A changed body, a changed signature and one signed too long ago.
    let mut forged = text.clone();
    forged.body = String::from_utf8(forged.body)
        .unwrap()
        .replace("coming", "falling")
        .into_bytes();
    assert_eq!(r.delivers(&forged).await, 401);
    if terms.provider == Provider::Telnyx {
        let old = r
            .fake
            .text_message(&r.url, "MSG0002", PHONE, "from last week", &[], now - 600);
        assert_eq!(r.delivers(&old).await, 401, "outside the replay window");
        assert_eq!(
            r.delivers(&r.fake.delivery_receipt("RCPT1", seconds()))
                .await,
            200,
            "a receipt is not something said"
        );
    } else {
        // Twilio signs no time. A request for a message its account never received is refused.
        let mut other = text.clone();
        other
            .headers
            .insert("x-twilio-signature", "AAAA".parse().unwrap());
        assert_eq!(r.delivers(&other).await, 401);
    }
    // A stranger's text is not part of this conversation, and is not kept.
    let stranger = r.fake.text_message(
        &r.url,
        "MSG0003",
        "+15550100077",
        "wrong number",
        &[],
        seconds(),
    );
    assert_eq!(r.delivers(&stranger).await, 200);
    // Out of order: a message sent before the last one arrives after it.
    let late = r.fake.text_message(
        &r.url,
        "MSG0004",
        PHONE,
        "sent earlier",
        &[],
        seconds() - 60,
    );
    assert_eq!(r.delivers(&late).await, 200);
    r.hears("sent earlier").await;
    assert_eq!(r.heard_texts().await, ["coming down", "sent earlier"]);

    // There is nothing to ask of a phone that has a message: a burn asks for no deletion, and
    // later messages still go out.
    r.burn(message).await;
    r.bob_says("bring boots").await;
    r.shows("bring boots").await;
    assert!(r.fake.posts().iter().all(|post| !post.deleted));

    // Bob links the number: the code is texted to it.
    r.links_bob(terms.workspace, PHONE, PHONE).await;
    let linked = r
        .fake
        .text_message(&r.url, "MSG0005", PHONE, "Bob here", &[], seconds());
    assert_eq!(r.delivers(&linked).await, 200);
    let heard = r.hears("Bob here").await;
    assert_eq!(
        heard["trust"]["Linked"]["principal"],
        serde_json::to_value(r.base.bob.principal).unwrap()
    );

    // An answer lost after the provider took a text: it is never sent twice (PRD §17.6 at-most-once
    // for phones), so the conversation waits for someone to say what happened.
    r.fake.fail_next(Fault::LostAnswer);
    r.bob_says("one knock").await;
    r.shows("one knock").await;
    tokio::time::sleep(ROUND * 2).await;
    assert_eq!(
        r.posted()
            .iter()
            .filter(|text| *text == "one knock")
            .count(),
        1
    );
    r.close().await;
}

#[test]
fn a_teams_channel_is_bridged_through_the_bot_connector() {
    world::on_large_stack(teams);
}
async fn teams() {
    let _serial = SERIAL.lock().await;
    let r = Running::start(&TEAMS).await;
    r.fake.fail_next(Fault::RateLimited);
    let message = r.bob_says("the review is at three").await;
    r.shows("the review is at three").await;
    assert_eq!(r.fake.posts().len(), 1);
    assert_eq!(r.fake.posts()[0].to, known::CONVERSATION);

    let activity = r.fake.activity(
        "message",
        "activity-1",
        "user-1",
        "I will be late",
        false,
        seconds(),
    );
    assert_eq!(r.delivers(&activity).await, 200);
    // The mention that brought the message to the bot is not part of what was said.
    let heard = r.hears("I will be late").await;
    assert_eq!(heard["account"]["user"], "user-1");
    assert_eq!(heard["account"]["workspace"], known::TENANT);
    assert_eq!(r.delivers(&activity).await, 200, "a repeat is acknowledged");
    // An expired token, none, and one whose signature is not the connector's.
    let expired = r.fake.activity(
        "message",
        "activity-2",
        "user-1",
        "stale",
        false,
        seconds() - 7200,
    );
    assert_eq!(r.delivers(&expired).await, 401);
    let mut anonymous = activity.clone();
    anonymous.headers.remove("authorization");
    assert_eq!(r.delivers(&anonymous).await, 401);
    let mut forged = activity.clone();
    let token = forged.headers["authorization"].to_str().unwrap().to_owned();
    let (signed, _) = token.rsplit_once('.').unwrap();
    forged
        .headers
        .insert("authorization", format!("{signed}.AAAA").parse().unwrap());
    let refused = r.delivers(&forged).await;
    assert!(matches!(refused, 400 | 401), "{refused}");
    // Edits, deletions and membership changes are not messages.
    for kind in ["messageUpdate", "messageDelete", "conversationUpdate"] {
        let other = r
            .fake
            .activity(kind, "activity-1", "user-1", "changed", false, seconds());
        assert_eq!(r.delivers(&other).await, 200);
    }
    // The connector stops accepting the bot's access token: the custodian mints another.
    r.fake.expire_tokens();
    r.bob_says("moved to four").await;
    r.shows("moved to four").await;

    r.links_bob(known::TENANT, "user-9", "a:user-9").await;
    let linked = r.fake.activity(
        "message",
        "activity-3",
        "user-9",
        "Bob here",
        false,
        seconds(),
    );
    assert_eq!(r.delivers(&linked).await, 200);
    let heard = r.hears("Bob here").await;
    assert_eq!(
        heard["trust"]["Linked"]["principal"],
        serde_json::to_value(r.base.bob.principal).unwrap()
    );
    assert_eq!(r.heard_texts().await, ["I will be late", "Bob here"]);

    // A card's button waits for a typed answer, which its client shows whoever pressed it. A
    // command typed to a bot is an ordinary message, and the 200 it got is all it waits for.
    let mut pressed = r
        .fake
        .activity("invoke", "activity-4", "user-9", "", false, seconds());
    let mut body: serde_json::Value = serde_json::from_slice(&pressed.body).unwrap();
    body["name"] = "adaptiveCard/action".into();
    body["value"] = serde_json::json!({"action": {"type": "Action.Execute", "verb": "deploy"}});
    pressed.body = serde_json::to_vec(&body).unwrap();
    let (status, answer) = pressed.answered(&r.ca, &r.url).await;
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!((status, &answer["statusCode"]), (200, &200.into()));
    assert_eq!(answer["type"], "application/vnd.microsoft.activity.message");
    assert!(
        answer["value"]
            .as_str()
            .unwrap()
            .contains("Nothing has run")
    );
    awaited("the button to be heard", || async {
        r.heard()
            .await
            .iter()
            .any(|message| message["operation"]["name"] == "teams.action")
    })
    .await;

    r.burn(message).await;
    awaited("the activity to be deleted", || async {
        r.fake.posts()[0].deleted
    })
    .await;
    r.detach().await;
    r.close().await;
}

/// A person texts the bridge's number to talk to Bob: a bridged pair opens, and what the two say
/// goes only between them, while the bridge's other conversation goes on (PRD §17.6 "Start
/// talking").
#[test]
fn a_text_to_the_bridge_starts_a_conversation_with_a_member() {
    world::on_large_stack(start_talking);
}
async fn start_talking() {
    let _serial = SERIAL.lock().await;
    let r = Running::start(&TELNYX).await;
    let caller = "+15550100055";
    let ask = r.fake.text_message(
        &r.url,
        "TALK1",
        caller,
        &format!("talk {}", world::BOB_HANDLE),
        &[],
        seconds(),
    );
    assert_eq!(r.delivers(&ask).await, 200);
    // The bridge says what it will create to the one who asked, before it creates it.
    awaited("the caller to be told", || async {
        r.fake
            .posts()
            .iter()
            .any(|post| post.to == caller && post.text.contains("Bridged conversation"))
    })
    .await;
    // Bob's own consent answers through his daemon's worker, and he joins the pair.
    let pair = world::until(&r.base.bob.endpoint, || async {
        for space in r.base.bob.endpoint.spaces().await.ok()? {
            let info = r.base.bob.endpoint.space_info(space).await.ok()?;
            if matches!(info.kind, rtk_sdk::SpaceKind::BridgedPair { .. }) {
                return Some(space);
            }
        }
        None
    })
    .await;
    let hello = r
        .fake
        .text_message(&r.url, "TALK2", caller, "is this Bob?", &[], seconds());
    assert_eq!(r.delivers(&hello).await, 200);
    awaited("Bob to hear the caller in their own space", || async {
        for row in r.base.bob.endpoint.history(pair).await.unwrap_or_default() {
            if let Ok(view) = r.base.bob.endpoint.bridge_message(row.message).await
                && let rtk_proto::Payload::External(external) = view.payload
                && String::from_utf8_lossy(&external.content).contains("is this Bob?")
            {
                return true;
            }
        }
        false
    })
    .await;
    // Nothing of it reached the space the bridge mirrors.
    assert!(r.heard().await.is_empty());
    let there = r
        .fake
        .text_message(&r.url, "MSG1", PHONE, "still me", &[], seconds());
    assert_eq!(r.delivers(&there).await, 200);
    r.hears("still me").await;
    r.close().await;
}
