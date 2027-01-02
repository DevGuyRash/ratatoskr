#![cfg(all(unix, feature = "notify"))]
//! GitHub, Discord, Slack, SMS (Telnyx and Twilio), Teams, Matrix and Telegram through a running bridge
//! process, and their notices through the recipient's own daemon (PRD §17.6, §17.3 I-1, §25 E3). The bridge is the shipped `BridgeServiceWorker` over a real broker,
//! with a real custodian behind its own socket; Alice's and Bob's daemons run their shipped
//! workers. Telephone calls (feature `voice`) are in `phone/calls.rs`, with real media processes. Each provider is a fake of its documented API that accepts a call only with the
//! credential the custodian holds, signs what it delivers, and misbehaves as the real one does.
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[path = "support/member_daemon.rs"]
mod member_daemon;
#[cfg(feature = "voice")]
#[path = "phone/calls.rs"]
mod phone_calls;
#[path = "../../rtk-bridges/tests/support/platform.rs"]
mod platform;
#[path = "support/platform_custody.rs"]
mod platform_custody;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[cfg(target_os = "linux")]
#[path = "../../rtk-e2e/tests/support/second_device.rs"]
mod second_device;
#[path = "../../rtk-bridges/tests/support/world.rs"]
mod world;

use member_daemon::Daemon;
use platform_custody::{Custody, Use};
use rtk_api::{
    dto::{
        BridgeAttachRequest, BridgeDetached, BridgeLinkRequest, BridgeView, BurnCopyState,
        Committed, ConfirmRequest, Rce, RegistrationRequest, Reply,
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
use rtk_types::{CustodianClass, MessageRef, Outcome, ProposalId, SpaceId};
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
    /// Slack and Discord: they call the bridge, whose network lets it open no connection to them.
    http: bool,
}
const GITHUB: Terms = Terms {
    provider: Provider::GitHub,
    platform: Platform::Github,
    role: BridgePlatform::Github,
    workspace: known::REPOSITORY,
    target: known::ISSUE,
    http: false,
};
const DISCORD: Terms = Terms {
    provider: Provider::Discord,
    platform: Platform::Discord,
    role: BridgePlatform::Discord,
    workspace: known::GUILD,
    target: known::CHANNEL,
    http: false,
};
/// The channel of the main thread, and a second one.
const DISCORD_CHANNELS: Terms = Terms {
    target: "900000000000000002,900000000000000004",
    ..DISCORD
};
const SLACK: Terms = Terms {
    provider: Provider::Slack,
    platform: Platform::Slack,
    role: BridgePlatform::Slack,
    workspace: known::TEAM,
    target: known::SLACK_CHANNEL,
    http: false,
};
const TELNYX: Terms = Terms {
    provider: Provider::Telnyx,
    platform: Platform::Sms,
    role: BridgePlatform::Sms,
    workspace: known::PROFILE,
    target: PHONE,
    http: false,
};
const TWILIO: Terms = Terms {
    provider: Provider::Twilio,
    platform: Platform::Sms,
    role: BridgePlatform::Sms,
    workspace: known::ACCOUNT,
    target: PHONE,
    http: false,
};
#[cfg(feature = "voice")]
const VOICE: Terms = Terms {
    provider: Provider::Telnyx,
    platform: Platform::Voice,
    role: BridgePlatform::Voice,
    workspace: known::APPLICATION,
    target: PHONE,
    http: false,
};
const TEAMS: Terms = Terms {
    provider: Provider::Teams,
    platform: Platform::Teams,
    role: BridgePlatform::Teams,
    workspace: known::TENANT,
    target: known::CONVERSATION,
    http: false,
};
const TELEGRAM: Terms = Terms {
    provider: Provider::Telegram,
    platform: Platform::Telegram,
    role: BridgePlatform::Telegram,
    workspace: "telegram",
    target: known::TELEGRAM_CHAT,
    http: false,
};
const MATRIX: Terms = Terms {
    provider: Provider::Matrix,
    platform: Platform::Matrix,
    role: BridgePlatform::Matrix,
    workspace: known::HOMESERVER,
    target: known::MATRIX_ROOM,
    http: false,
};
const SLACK_HTTP: Terms = Terms {
    http: true,
    ..SLACK
};
const DISCORD_HTTP: Terms = Terms {
    http: true,
    ..DISCORD
};
impl Terms {
    /// The account of the platform the credential is for, as its creator fixes it.
    fn account(&self) -> String {
        match self.provider {
            Provider::GitHub => known::REPOSITORY.into(),
            Provider::Discord => "bridge".into(),
            Provider::Slack => known::TEAM.into(),
            Provider::Telnyx if self.platform == Platform::Voice => {
                format!("{}/{}", known::APPLICATION, known::NUMBER)
            }
            Provider::Telnyx => known::NUMBER.into(),
            Provider::Twilio => known::ACCOUNT.into(),
            Provider::Teams => format!("{}/teams", known::APP),
            Provider::Telegram => known::TELEGRAM_BOT.into(),
            Provider::Matrix => known::MATRIX_BOT.into(),
        }
    }
    /// Whether the platform calls the bridge, which then serves an endpoint of its own.
    fn calls(&self) -> bool {
        self.http
            || !matches!(
                self.provider,
                Provider::Discord | Provider::Slack | Provider::Telegram | Provider::Matrix
            )
    }
}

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
    /// What `service` was started with, to start it again.
    #[allow(dead_code)]
    role: Role,
    /// The credential that opens Slack's socket, which the operator has yet to configure.
    socket: Option<rtk_types::SecretHandleId>,
    alice: Daemon,
    alice_worker: BridgeWorker,
    bob: Daemon,
    bob_worker: BridgeWorker,
    view: BridgeView,
    /// Bob as a person who has only the shipped programs, where the test gives him nothing else.
    #[cfg(target_os = "linux")]
    person: Option<person::Person>,
    _state: tempfile::TempDir,
    _fresh: world::Fresh,
}

/// The bridge of `principal` as the operator of a custodian on another machine names it there.
#[cfg(feature = "remote-custodian")]
fn served(
    terms: &Terms,
    principal: rtk_types::PrincipalId,
    destinations: &[String],
) -> rtk_custodian::ServedBridge {
    rtk_custodian::ServedBridge::new(
        principal,
        terms.platform.name(),
        [terms.account()],
        destinations.to_vec(),
    )
    .unwrap()
}

/// Serve `role` as a daemon whose configuration names `named` as its remote custodian. The uses go
/// to `holder`, the one that has the credential.
#[cfg(feature = "remote-custodian")]
async fn serve_remotely(
    daemon: &Daemon,
    named: &Custody,
    holder: &Custody,
    role: &Role,
) -> BridgeServiceWorker {
    use rtkd_core::custody::CustodianPeer;
    let mut context = (*daemon.context).clone();
    let files = context.state_dir.clone();
    let connect = async |custody: &Custody| {
        CustodianPeer::Remote(Arc::new(custody.remote(&files, true).await))
    };
    context.custodian = Some(connect(named).await);
    BridgeServiceWorker::start(Arc::new(context), connect(holder).await, role.clone()).unwrap()
}

fn key_store(state: &std::path::Path) -> Arc<rtk_crypto::FileKeyStore> {
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let machine_key = rtk_crypto::MachineKey::load_or_create(&state.join("machine.key")).unwrap();
    Arc::new(
        rtk_crypto::FileKeyStore::create(
            &state.join("keys.rce"),
            rtk_crypto::Unlock::MachineKey(&machine_key),
            Default::default(),
            &machine,
        )
        .unwrap(),
    )
}
/// A space `owner` administers for its own credentials. Using one is a right of its own there, as
/// for any member (PRD §12.1).
async fn secret_space(
    base: &Base,
    owner: &sdk::Member,
    client: &Arc<rtk_sdk::BrokerClient>,
) -> SpaceId {
    let space = owner
        .endpoint
        .create_space(
            base.world.pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    base.world.publish(owner, client, space).await;
    let mut rights = owner
        .endpoint
        .authority_view(space, owner.principal)
        .await
        .unwrap()
        .rights;
    rights.insert(rtk_policy::Right::new("secret:use").unwrap());
    let granted = owner
        .endpoint
        .publish_authority(
            space,
            owner.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(granted, sdk::WAIT).await.unwrap();
    space
}
/// How the daemon in `state` reaches the world's broker.
fn remote_broker(base: &Base, member: &sdk::Member, state: &std::path::Path) {
    let broker = (base.world.port, base.world.ca.cert_der().to_vec());
    provision_broker(base, member, state, broker);
}
fn provision_broker(
    base: &Base,
    member: &sdk::Member,
    state: &std::path::Path,
    (port, ca): (u16, Vec<u8>),
) {
    std::fs::write(
        state.join("remote-broker.rce"),
        rtk_codec::to_vec(&rtkd_core::endpoint::RemoteBrokerProvision {
            server_rotations: Vec::new(),
            endpoint: format!("wss://127.0.0.1:{port}/v1/ws"),
            ca,
            broker: member.endpoint.secret_sequencer_key(),
            anchor: rtk_sdk::local_broker::TrustAnchor {
                org: base.world.pki.org,
                root: base.world.pki.root.verifying_key(),
                authorities: vec![base.world.pki.authority_cert.clone()],
                namespace: None,
                probationary: false,
                generation: 0,
                signers: None,
            },
            addresses: vec!["127.0.0.1".parse().unwrap()],
            behind_proxy: false,
        })
        .unwrap(),
    )
    .unwrap();
}

impl Running {
    async fn start(terms: &Terms) -> Self {
        Self::start_for(terms, false).await
    }
    /// With `shipped`, Bob decides everything through `rtk` and `rtkd device`, and has no second
    /// device before he needs one.
    async fn start_for(terms: &Terms, shipped: bool) -> Self {
        Self::start_on(Arc::new(rtk_env::SystemClock), terms, shipped).await
    }
    async fn start_on(clock: Arc<dyn rtk_env::Clock>, terms: &Terms, shipped: bool) -> Self {
        Self::start_with_keys(clock, terms, shipped, None, CustodianClass::Sc2).await
    }
    /// The same, with the credential in a custodian on another machine that its operator set up for
    /// this bridge alone (PRD §17.5).
    #[cfg(feature = "remote-custodian")]
    async fn start_held_elsewhere(terms: &Terms) -> Self {
        let clock = Arc::new(rtk_env::SystemClock);
        Self::start_with_keys(clock, terms, false, None, CustodianClass::Sc1).await
    }
    async fn start_with_keys(
        clock: Arc<dyn rtk_env::Clock>,
        terms: &Terms,
        shipped: bool,
        peer: Option<serde_json::Value>,
        custodian: CustodianClass,
    ) -> Self {
        let relay = peer.is_some();
        let base = Base::build_for(clock, terms.platform).await;
        let ca = TestCa::new();
        let fake = ProviderFake::start(&ca, terms.provider).await;
        if let Some(keys) = peer {
            fake.matrix_peer(keys);
        }
        if terms.provider == Provider::Telegram {
            // The group talked before anybody bridged it, and Telegram keeps that for a day.
            fake.telegram_says(terms.target.parse().unwrap(), 41, "before the bridge");
        }
        if terms.provider == Provider::Matrix {
            // An operator joined the bridge's account to the room, which has a past.
            fake.matrix_says(terms.target, "@ann:matrix.example", "before the bridge");
            fake.matrix_joined(terms.target);
        }
        let mut origins = vec![fake.url(), fake.media_url()];
        if matches!(terms.provider, Provider::Discord | Provider::Slack) {
            origins.push(fake.gateway().0);
        }
        origins.dedup();
        let custody = Custody::claiming(custodian, &ca, &origins).await;
        #[cfg(feature = "remote-custodian")]
        if custodian == CustodianClass::Sc1 {
            custody
                .custodian
                .serve_only(served(terms, base.member.principal, &origins));
        }
        if terms.provider == Provider::Slack {
            // Require the actual delivery receipt for posts, including a rate-limited retry.
            // Socket reads must still proceed without an external effect of their own.
            custody
                .custodian
                .pin_feed(base.member.endpoint.secret_sequencer_key())
                .unwrap();
        }
        let state = rtk_testkit::private_tempdir().unwrap();
        let keys = key_store(state.path());
        // The operator provisions the credential in a space the bridge itself administers.
        let provisioning = secret_space(&base, &base.member, &base.m).await;
        let port = rtk_testkit::free_port();
        let url = format!("https://localhost:{port}/platform/events");
        #[cfg(feature = "voice")]
        let calls = if terms.platform == Platform::Voice {
            phone_calls::configuration().await
        } else {
            String::new()
        };
        #[cfg(not(feature = "voice"))]
        let calls = String::new();
        if !calls.is_empty() {
            std::fs::write(state.path().join("daemon.toml"), &calls).unwrap();
        }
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
        let socket = if terms.provider == Provider::Slack {
            let (gateway, gateway_pin) = fake.gateway();
            let reading = Use {
                operation: "receive",
                platform: "slack",
                account: terms.account(),
                gateway,
                gateway_pin,
                origin: fake.url(),
                pin: fake.spki(),
            };
            let token = fake.app_token();
            Some(
                custody
                    .credential(state.path(), &base.member, provisioning, &token, &[reading])
                    .await,
            )
        } else {
            None
        };
        // The bridge reads the log at its broker, and this world's broker keeps another one.
        let log = (base.log.port, base.log_ca.cert_der().to_vec());
        provision_broker(&base, &base.member, state.path(), log);
        let bridge_daemon = Daemon::start_in(
            &base,
            &base.member,
            base.m.clone(),
            state.path().to_owned(),
            true,
            Some(keys),
        )
        .await;
        let role = Role {
            platform: terms.role,
            config,
        };
        #[cfg(feature = "remote-custodian")]
        let service = if custodian == CustodianClass::Sc1 {
            serve_remotely(&bridge_daemon, &custody, &custody, &role).await
        } else {
            BridgeServiceWorker::start(bridge_daemon.context.clone(), custody.gate(), role.clone())
                .unwrap()
        };
        #[cfg(not(feature = "remote-custodian"))]
        let service =
            BridgeServiceWorker::start(bridge_daemon.context.clone(), custody.gate(), role.clone())
                .unwrap();
        let alice = Daemon::configured(&base, &base.alice, base.a.clone(), &calls).await;
        let alice_worker = BridgeWorker::start(alice.context.clone());
        #[cfg(target_os = "linux")]
        let (bob, person) = if shipped {
            let (daemon, person) = person::Person::start(&base, &base.bob, &base.b).await;
            (daemon, Some(person))
        } else {
            let daemon = Daemon::configured(&base, &base.bob, base.b.clone(), &calls).await;
            (daemon, None)
        };
        #[cfg(not(target_os = "linux"))]
        let bob = {
            assert!(!shipped);
            Daemon::configured(&base, &base.bob, base.b.clone(), &calls).await
        };
        let bob_worker = BridgeWorker::start(bob.context.clone());
        #[cfg(target_os = "linux")]
        let view = match &person {
            Some(person) => {
                person
                    .approves_the_bridge(&base, &alice, &bob, terms.platform, relay)
                    .await
            }
            None => attach_mode(&base, &alice, &bob, terms.platform, relay).await,
        };
        #[cfg(not(target_os = "linux"))]
        let view = attach_mode(&base, &alice, &bob, terms.platform, relay).await;
        let bridge = base.member.principal;
        awaited("the bridge to join the space", || async {
            base.member
                .endpoint
                .space_info(base.space)
                .await
                .is_ok_and(|info| info.members.contains(&bridge))
        })
        .await;
        world::acknowledge_growth(&base.carol, base.space, bridge).await;
        #[cfg(target_os = "linux")]
        match &person {
            Some(person) => person.acknowledges_growth(&base, &bob).await,
            None => world::acknowledge_growth(&base.bob, base.space, bridge).await,
        }
        #[cfg(not(target_os = "linux"))]
        world::acknowledge_growth(&base.bob, base.space, bridge).await;
        awaited("the bridge to be a declared recipient", || async {
            completed(
                alice
                    .call::<ops::SpaceInventory>(&rtk_api::dto::SpaceRequest { space: base.space })
                    .await
                    .reply,
            )
            .declared_destinations
            // The workspace itself, which only the bridge's operator knows (PRD §17.6).
            .contains(&format!(
                "\"{}\" via {}",
                terms.workspace,
                if relay {
                    "relay-sealed bridge"
                } else {
                    "mirror bridge"
                }
            ))
        })
        .await;
        // Publishing a standing opt-in waits for the same audience review as a message.
        for member in [&base.alice, &base.bob, &base.carol] {
            world::catch_up(member, base.space, &base.alice).await;
            #[cfg(target_os = "linux")]
            if member.device == base.bob.device
                && let Some(person) = &person
            {
                let thread = member
                    .endpoint
                    .space_info(base.space)
                    .await
                    .unwrap()
                    .main_thread;
                let error = member
                    .endpoint
                    .send_text(base.space, thread, "not sent before review".into())
                    .await
                    .unwrap_err();
                let rtk_sdk::SdkError::CeremonyRequired(proposal) = error else {
                    panic!("{error}")
                };
                let shown = member.endpoint.proposal(proposal).await.unwrap().text;
                assert!(
                    shown.contains("bridge-opt-in")
                        && shown.contains(&view.registration.to_string()),
                    "{shown}"
                );
                person.confirms(&bob, proposal).await;
                continue;
            }
            world::review_destinations(member, base.space).await;
        }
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
            _fresh: base.stay_fresh(),
            base,
            ca,
            fake,
            custody,
            url,
            bridge_daemon,
            service,
            role,
            socket,
            alice,
            alice_worker,
            bob,
            bob_worker,
            view,
            #[cfg(target_os = "linux")]
            person,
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
                Provider::Telnyx if terms.platform == Platform::Sms => "sms",
                Provider::Twilio => "twilio",
                _ => terms.platform.name(),
            },
            account: terms.account(),
            gateway,
            gateway_pin,
            origin: fake.url(),
            pin: fake.spki(),
        };
        let (gateway, pin) = match terms.provider {
            Provider::Matrix if fake.matrix_peer_keys().is_some() => {
                let keys = fake.matrix_peer_keys().unwrap();
                let mut pins = serde_json::json!({});
                for key in keys.as_array().unwrap() {
                    let device = &key["device_keys"];
                    pins[device["user_id"].as_str().unwrap()] =
                        serde_json::json!({"PEER":device["keys"]["ed25519:PEER"]});
                }
                (
                    serde_json::json!({"room":terms.target,"device":"RELAY","pins":pins})
                        .to_string(),
                    fake.spki(),
                )
            }
            Provider::Discord => fake.gateway(),
            // The one place a call's audio may go: the bridge's own listener.
            Provider::Telnyx if terms.platform == Platform::Voice => {
                (format!("wss://localhost:{port}"), [0; 32])
            }
            Provider::Twilio => (known::NUMBER.into(), [0; 32]),
            Provider::Teams => (
                format!("{}/botframework.com/oauth2/v2.0/token", fake.url()),
                fake.spki(),
            ),
            _ => (fake.media_url(), fake.spki()),
        };
        let mut uses: Vec<Use> = ["send", "upload", "download", "receive"]
            .into_iter()
            // Slack reads with another token, which its test configures.
            .filter(|operation| terms.provider != Provider::Slack || *operation != "receive")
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
            "operator = \"{OPERATOR}\"\nspaces = [{{ id = \"{}\", creator = \"{}\" }}]\nworkspace = \"{}\"\ntarget = \"{}\"\ncredential = \"{credential}\"\n",
            base.space, base.alice.principal, terms.workspace, terms.target
        );
        if terms.provider == Provider::GitHub {
            file.push_str("private_repository = true\n");
        }
        if terms.calls() {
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
                Provider::GitHub | Provider::Slack => {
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
                Provider::Discord => {
                    file.push_str(&format!("public_key = \"{}\"\n", fake.application_key()));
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

    /// Bob says `text` in the space, allowing it onto this platform. The bridge's declaration is a
    /// growth that he confirms through his own daemon before he says more (PRD §4.3). It can reach
    /// his endpoint before he sends, which is then refused, or after, and the send waits.
    async fn bob_says(&self, text: &str) -> MessageRef {
        self.bob_sends(text, &[]).await
    }
    /// The same, with files: each a name, a media type and bytes.
    async fn bob_sends(&self, text: &str, files: &[(&str, &str, &[u8])]) -> MessageRef {
        let info = self.base.bob.endpoint.space_info(self.base.space).await;
        self.bob_sends_in(info.unwrap().main_thread, text, files)
            .await
    }
    async fn bob_sends_in(
        &self,
        thread: rtk_types::ThreadId,
        text: &str,
        files: &[(&str, &str, &[u8])],
    ) -> MessageRef {
        let bob = &self.base.bob.endpoint;
        let deadline = tokio::time::Instant::now() + PATIENCE;
        let sent = loop {
            match bob.send(self.bob_composes(thread, text, files).await).await {
                Ok(sent) => break sent,
                Err(rtk_sdk::SdkError::CeremonyRequired(growth)) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "what Bob confirmed goes on holding his message"
                    );
                    self.bob_confirms(growth).await;
                }
                Err(error) => panic!("Bob's message was refused: {error:?}"),
            }
        };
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
                self.bob_confirms(proposal).await;
            }
        }
        bob.sent_ref(sent).await.unwrap()
    }

    async fn bob_composes(
        &self,
        thread: rtk_types::ThreadId,
        text: &str,
        files: &[(&str, &str, &[u8])],
    ) -> rtk_sdk::Compose {
        let bob = &self.base.bob.endpoint;
        let mut compose = rtk_sdk::Compose::new(
            self.base.space,
            thread,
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
        for (name, media_type, bytes) in files {
            let prepared = bob
                .prepare_attachment(
                    self.base.space,
                    std::io::Cursor::new(bytes.to_vec()),
                    (*name).into(),
                    (*media_type).into(),
                    bytes.len() as u64,
                    self.base.b.as_ref(),
                )
                .await
                .unwrap();
            compose.attachments.push(prepared);
        }
        compose
    }

    async fn bob_confirms(&self, proposal: ProposalId) {
        #[cfg(target_os = "linux")]
        if let Some(person) = &self.person {
            return person.confirms(&self.bob, proposal).await;
        }
        confirm(&self.bob, &self.base.bob, proposal).await;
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

    /// The one file that came with what a platform user said, as Alice's own client reads it: `size`
    /// bytes, and no more of it.
    async fn file_with(&self, text: &str, size: usize) -> Vec<u8> {
        let alice = &self.base.alice.endpoint;
        for row in alice.history(self.base.space).await.unwrap() {
            if row.kind == rtk_types::Kind::External
                && let Ok(view) = alice.bridge_message(row.message).await
                && let rtk_proto::Payload::External(external) = view.payload
                && serde_json::from_slice::<serde_json::Value>(&external.content).unwrap()["text"]
                    == text
            {
                let chunk = completed(
                    self.alice
                        .call::<ops::AttachmentRead>(&rtk_api::dto::AttachmentReadRequest {
                            message: row.message,
                            index: 0,
                            offset: 0,
                            length: size as u32,
                        })
                        .await
                        .reply,
                );
                assert!(chunk.complete);
                return chunk.data;
            }
        }
        panic!("nobody said {text:?}")
    }
    /// A burn takes back the file as well as the words about it, and `told` is what the one who
    /// burned it reads of the file.
    async fn burned_with_its_file(&self, message: MessageRef, text: &str, file: &str, told: &str) {
        self.burns(message).await;
        awaited("the words and their file to be deleted", || async {
            let posts = self.fake.posts();
            [text, file].iter().all(|wanted| {
                posts
                    .iter()
                    .any(|post| post.text == *wanted && post.deleted)
            })
        })
        .await;
        let statement = self.copy_becomes(message, BurnCopyState::Requested).await;
        assert!(statement.contains(told), "{statement}");
    }
    /// What is burned while the platform holds the bridge off is never posted there, and what is
    /// said next is.
    async fn burned_unsent(&self) {
        // As many refusals as make the bridge leave the platform alone for a minute.
        const HELD_OFF: usize = 3;
        for _ in 0..HELD_OFF {
            self.fake.fail_next(Fault::RateLimited);
        }
        let slip = self.bob_says("a slip of the tongue").await;
        awaited("a first try at posting it", || async {
            self.fake.faults_left() < HELD_OFF
        })
        .await;
        self.burn(slip).await;
        self.bob_says("never mind").await;
        self.shows("never mind").await;
        assert!(
            !self.posted().iter().any(|text| text.contains("a slip")),
            "{:?}",
            self.posted()
        );
    }
    /// Alice burns `message` through her daemon, and reads what is known of the bridge's copy.
    async fn burns(&self, message: MessageRef) -> rtk_api::dto::BurnCopyView {
        self.base
            .grant(&self.base.alice, |rights| {
                rights.insert(rtk_policy::Right::new("burn").unwrap());
            })
            .await;
        self.copy_of(message).await
    }
    async fn copy_of(&self, message: MessageRef) -> rtk_api::dto::BurnCopyView {
        let burned = completed(
            self.alice
                .call::<ops::Burn>(&rtk_api::dto::BurnRequest {
                    message,
                    preserve_for_report: None,
                })
                .await
                .reply,
        );
        assert_eq!(burned.copies.len(), 1, "one bridge mirrors the space");
        burned.copies.into_iter().next().unwrap()
    }
    /// Repeating the burn says what became of the copy.
    async fn copy_becomes(&self, message: MessageRef, state: BurnCopyState) -> String {
        awaited("the bridge's word on its copy", || async {
            self.copy_of(message).await.state == state
        })
        .await;
        self.copy_of(message).await.statement
    }

    /// Bob asks to link `user` on the platform to himself. The bridge says the code to that
    /// account alone, and his enrolled device confirms it (PRD §17.6, §20.1).
    async fn links_bob(&self, workspace: &str, user: &str, private: &str) {
        self.links_bob_in(workspace, user, |_| private.to_owned())
            .await;
    }
    /// The same, where the bridge first opens the private conversation `private` then names.
    async fn links_bob_in(
        &self,
        workspace: &str,
        user: &str,
        private: impl Fn(&ProviderFake) -> String,
    ) {
        let account = format!("{workspace}/{user}");
        let before = self.fake.posts().len();
        let (request, held) = self.begins_link(account).await;
        let said = self
            .fake
            .posts()
            .into_iter()
            .skip(before)
            .find(|post| post.text.contains("link code is "))
            .expect("the code went to the platform");
        assert_eq!(
            said.to,
            private(&self.fake),
            "the code is said to that account alone"
        );
        let code = said
            .text
            .split("link code is ")
            .nth(1)
            .and_then(|rest| rest.split('.').next())
            .unwrap()
            .to_owned();
        self.confirms_link(request, held, code).await;
    }
    /// Bob asks to link `account`, and the bridge has said the code.
    async fn begins_link(&self, account: String) -> (BridgeLinkRequest, rtk_proto::Proposal) {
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
        (request, held)
    }
    async fn confirms_link(
        &self,
        request: BridgeLinkRequest,
        held: rtk_proto::Proposal,
        code: String,
    ) {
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

    /// The operation `account` typed waits for `daemon`'s owner, whom the space's policy names as an
    /// approver, in the list their own client reads.
    async fn proposed(&self, daemon: &Daemon, account: &str) -> rtk_proto::Proposal {
        let held = std::sync::Mutex::new(None);
        awaited("the approver to be asked", || async {
            let page = completed(
                daemon
                    .call::<ops::BridgeProposals>(&Default::default())
                    .await
                    .reply,
            );
            let found = page
                .items
                .into_iter()
                .find(|item| item.rendered.contains(account));
            let there = found.is_some();
            *held.lock().unwrap() = found;
            there
        })
        .await;
        let item = held.into_inner().unwrap().unwrap();
        assert_eq!(item.registration, self.view.registration);
        let proposal = item.proposal.decode().unwrap();
        assert_eq!(
            item.rendered,
            rtk_bridges::identity::render(&proposal).unwrap()
        );
        proposal
    }
    /// `member` confirms a proposed operation on their enrolled device, through their daemon.
    async fn decides(
        &self,
        daemon: &Daemon,
        member: &sdk::Member,
        proposal: &rtk_proto::Proposal,
    ) -> Reply<Committed> {
        let rendered = rtk_bridges::identity::render(proposal).unwrap();
        let digest = rtk_proto::rendered_digest(proposal, &rendered).unwrap();
        daemon
            .call::<ops::BridgeConfirm>(&ConfirmRequest {
                secret_grants: Vec::new(),
                proposal: proposal.id,
                confirmation: Some(Rce::new(&confirmation(member, proposal, digest)).unwrap()),
            })
            .await
            .reply
    }
    /// Who asked the space to run what, in order.
    async fn requests(&self) -> Vec<(rtk_types::PrincipalId, String)> {
        let alice = &self.base.alice.endpoint;
        let mut out = Vec::new();
        for row in alice.history(self.base.space).await.unwrap() {
            if row.kind == rtk_types::Kind::Request
                && let Ok(body) = alice.body(row.message).await
                && let rtk_proto::Payload::Request(request) = body.payload
            {
                out.push((row.sender, request.op));
            }
        }
        out
    }

    /// The files the bridge keeps on its disk for a provider to fetch.
    fn kept_files(&self) -> u32 {
        rusqlite::Connection::open(self._state.path().join("bridge-role/bridge.db"))
            .unwrap()
            .query_row(
                "SELECT count(*) FROM endpoint_kv WHERE instr(key, CAST('media-file' AS BLOB))",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    /// Alice detaches the bridge: an authority event, after which nothing crosses either way.
    async fn detach(&self) {
        let before = self.fake.posts().len();
        let _: BridgeDetached = completed(
            self.alice
                .call::<ops::BridgeDetach>(&RegistrationRequest {
                    registration: self.view.registration,
                })
                .await
                .reply,
        );
        // Until it is answered, a post that was due may still go out.
        let answered = self.fake.posts().len();
        let late = "said on Slack after the detach";
        if self.socket.is_some() {
            self.fake.slack_says("U0ANN", late, false);
        }
        self.bob_says("after the detach").await;
        tokio::time::sleep(ROUND).await;
        assert!(!self.heard_texts().await.contains(&late.to_owned()));
        let since: Vec<_> = self.fake.posts()[answered..]
            .iter()
            .map(|post| post.text.clone())
            .collect();
        assert!(
            since.is_empty(),
            "posted after the detach was answered: {since:?}, and {} while it was not",
            answered - before
        );
    }
    /// Its attachment ended, so the bridge asks to leave, and somebody's device takes it out.
    async fn bridge_is_out(&self) {
        let (bob, bridge) = (&self.base.bob.endpoint, self.base.member.principal);
        sdk::eventually(bob, || async {
            let info = bob.space_info(self.base.space).await.unwrap();
            !info.members.contains(&bridge)
        })
        .await;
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
/// What Alice asks for when she attaches the bridge.
fn attachment(base: &Base, platform: Platform) -> BridgeAttachRequest {
    BridgeAttachRequest {
        space: base.space,
        principal: base.member.principal,
        platform: serde_json::from_value(platform.name().into()).unwrap(),
        mode: Some(rtk_proto::BridgeMode::Mirror),
        operator: OPERATOR.into(),
        infrastructure: "Acme Cloud".into(),
        stance: platform.outbound_kind().default_stance(),
        approval: None,
        relay_certificate: None,
    }
}
/// Alice asks her daemon to attach the bridge. Her own approval does not count (PRD §17.6); Bob
/// approves what his device shows him, and her daemon attaches.
async fn attach(base: &Base, alice: &Daemon, bob: &Daemon, platform: Platform) -> BridgeView {
    attach_mode(base, alice, bob, platform, false).await
}
async fn attach_mode(
    base: &Base,
    alice: &Daemon,
    bob: &Daemon,
    platform: Platform,
    relay: bool,
) -> BridgeView {
    // Neither watches the log itself: who the bridge is comes from the broker's.
    let runtime = alice.context.endpoint().unwrap();
    assert!(runtime.kt_source().await.is_none());
    let mut request = attachment(base, platform);
    if relay {
        request.mode = Some(rtk_proto::BridgeMode::RelaySealed);
    }
    let proposal = match alice.call::<ops::BridgeAttach>(&request).await.reply {
        Reply::Reported {
            outcome: Outcome::CeremonyRequired,
            proposal_id: Some(proposal),
            ..
        } => proposal,
        reply => panic!("the space's approval is a ceremony: {reply:?}"),
    };
    confirm(alice, &base.alice, proposal).await;
    // Bob's own client lists what waits for him, and says which bridge it is before he prepares
    // anything.
    let asks = world::until(&base.bob.endpoint, || async {
        let page = completed(
            bob.call::<ops::ApprovalList>(&Default::default())
                .await
                .reply,
        );
        (!page.items.is_empty()).then_some(page.items)
    })
    .await;
    assert_eq!(asks.len(), 1);
    assert_eq!(asks[0].requester, base.alice.principal);
    assert_eq!(asks[0].operation, "bridge:attach");
    for shown in [
        platform.display_name(),
        OPERATOR,
        &base.member.principal.to_string(),
        if relay {
            "Matrix homeservers see ciphertext"
        } else {
            "this platform keeps what it receives"
        },
    ] {
        assert!(asks[0].rendered.contains(shown), "{}", asks[0].rendered);
    }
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
                // The floor says the same as the words (PRD §14.8).
                let floor = match result.provenance.as_deref() {
                    Some(NOBODY) => rtk_api::dto::TrustFloorView::External,
                    _ => rtk_api::dto::TrustFloorView::BridgeAsserted,
                };
                assert_eq!(result.trust, floor);
                result.provenance
            }
            _ => None,
        }
    })
    .await
}
const NOBODY: &str = world::MEMBERS_WORD;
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

    // A command in a comment is a proposal, never run. A forge cannot be told a code in private, so
    // no account links, and what one types is asked of the approvers the space's policy names.
    assert_eq!(
        r.delivers(
            &r.fake
                .comment("created", known::ISSUE, 504, 42, "rtk deploy web")
        )
        .await,
        200
    );
    r.hears("rtk deploy web").await;
    let bobs = r.proposed(&r.bob, "github:acme/ops/42").await;
    let alices = r.proposed(&r.alice, "github:acme/ops/42").await;
    assert_eq!(
        (bobs.id, bobs.principal),
        (alices.id, r.base.bob.principal),
        "one operation, asked of each as their own decision"
    );
    assert!(r.requests().await.is_empty(), "asked, and not run");
    // It runs under the authority of whoever confirms it. Bob has no right to deploy, and his
    // trying leaves it to someone who has; once Alice grants him the right he can.
    let refused = r.decides(&r.bob, &r.base.bob, &bobs).await;
    assert!(
        matches!(
            refused,
            Reply::Reported {
                outcome: Outcome::PolicyDenied,
                ..
            }
        ),
        "{refused:?}"
    );
    r.base
        .grant(&r.base.bob, |rights| {
            rights.insert(rtk_policy::Right::new("deploy").unwrap());
        })
        .await;
    let _: Committed = completed(r.decides(&r.bob, &r.base.bob, &bobs).await);
    awaited("the operation to be asked for", || async {
        r.requests().await == [(r.base.bob.principal, "deploy".to_owned())]
    })
    .await;
    // It is spent for everyone it was proposed to.
    awaited("nothing to wait for Alice", || async {
        completed(
            r.alice
                .call::<ops::BridgeProposals>(&Default::default())
                .await
                .reply,
        )
        .items
        .is_empty()
    })
    .await;
    let late = r.decides(&r.alice, &r.base.alice, &alices).await;
    assert!(
        matches!(
            late,
            Reply::Reported {
                outcome: Outcome::NotFound,
                ..
            }
        ),
        "{late:?}"
    );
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

    // A picture goes into the repository, and an answer lost on the way does not leave a second one.
    let pictured = r
        .bob_sends("the graph", &[("graph.png", "image/png", b"a picture")])
        .await;
    r.shows("the graph").await;
    assert_eq!(r.fake.repository_files().len(), 1);
    // The person who burns it is told at once what a burn does to files there, and afterwards what
    // it did: the file is gone from the repository as it is now, and not from its history.
    let history = "the file stays in the repository's history";
    let first = r.burns(pictured).await;
    assert_eq!(first.state, BurnCopyState::Unknown);
    assert!(first.statement.contains(history), "{}", first.statement);
    awaited("the picture to leave the repository", || async {
        r.fake.repository_files().is_empty()
    })
    .await;
    let told = r.copy_becomes(pictured, BurnCopyState::Requested).await;
    assert!(told.contains("copied to GitHub at"), "{told}");
    assert!(told.contains(history), "{told}");

    // A burn asks GitHub to delete the comment; one already gone does not hold up the thread.
    r.burn(message).await;
    awaited("the comment to be deleted", || async {
        r.fake.posts()[0].deleted
    })
    .await;
    let remaining = r.bob_says("still here").await;
    r.shows("still here").await;
    // The repository is opened to everybody (PRD §25 E3): nothing more goes there, whatever the
    // operator attested, and what was said meanwhile follows once it is private again.
    r.fake.make_public(true);
    r.bob_says("for the team only").await;
    let passes = tokio::time::Instant::now() + Duration::from_secs(12);
    while tokio::time::Instant::now() < passes {
        assert!(
            !r.posted()
                .iter()
                .any(|text| text.contains("for the team only")),
            "posted to a public repository"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    r.fake.make_public(false);
    r.shows("for the team only").await;
    vouched(&r).await;
    // Someone who joins now never saw the attachment announced, and is handed it with the space.
    let (late, late_client) = r.base.late_member(r.base.space).await;
    let signed = serde_json::json!({"MemberVerified": {"principal": r.base.bob.principal}});
    let told = said_as(&r, &r.base.member, &r.base.m, "github", "43", &signed).await;
    assert!(told.starts_with("member-verified"), "{told}");
    checked_as(&late, &late_client, r.base.space, "pay the invoice", &told).await;
    r.detach().await;
    r.bridge_is_out().await;
    let ended = r.copy_of(remaining).await;
    assert_eq!(ended.state, BurnCopyState::Unknown);
    assert!(ended.statement.contains("GitHub") && ended.statement.contains("ended"));
    awaited("withdraw the comment after leaving", || async {
        r.fake
            .posts()
            .iter()
            .any(|post| post.text.contains("still here") && post.deleted)
    })
    .await;
    // Nothing is taken in either: there is nowhere for it to go.
    let late = r.fake.comment("created", known::ISSUE, 505, 42, "too late");
    assert_eq!(late.deliver(&r.ca, &r.url).await, 503);
    r.close().await;
}

/// What the external message that says `text` is told as once its `reader`, who has no daemon to do
/// it, has checked who sent it. Until then it carries the word of the member that sealed it alone.
async fn checked_as(
    reader: &sdk::Member,
    client: &rtk_sdk::BrokerClient,
    space: SpaceId,
    text: &str,
    expected: &str,
) {
    world::vouched_as(reader, space, text, world::MEMBERS_WORD).await;
    client.confirm_bridge_messages(space).await.unwrap();
    world::vouched_as(reader, space, text, expected).await;
}

/// What a member's daemon lists as attached.
async fn listed(daemon: &Daemon) -> Vec<rtk_types::RegistrationId> {
    completed(
        daemon
            .call::<ops::BridgeList>(&Default::default())
            .await
            .reply,
    )
    .items
    .iter()
    .map(|view| view.registration)
    .collect()
}

#[test]
fn a_later_member_opts_in_through_their_own_daemon() {
    world::on_large_stack(later_member);
}
/// Bob approved the attachment and is gone when Dora joins. Her daemon finds it by itself, publishes
/// the opt-in of her manifest, and her message is posted.
async fn later_member() {
    let _serial = SERIAL.lock().await;
    let r = Running::start(&GITHUB).await;
    let (base, space) = (&r.base, r.base.space);
    let removal = base.alice.endpoint.remove_device(space, base.bob.device);
    base.a
        .wait_accepted(removal.await.unwrap(), sdk::WAIT)
        .await
        .unwrap();
    let (dora, client) = base.joins_late(space, 9206, &[]).await;
    world::acknowledge_pending(&base.alice, space).await;
    world::acknowledge_growth(&base.carol, space, dora.principal).await;
    let daemon = Daemon::start_for(base, &dora, client.clone()).await;
    let worker = BridgeWorker::start(daemon.context.clone());
    assert_eq!(listed(&daemon).await, [r.view.registration]);
    awaited("Dora's opt-in at the bridge", || async {
        base.member
            .endpoint
            .consent_projections(space, [dora.principal].into())
            .await
            .is_ok_and(|projections| {
                projections
                    .fresh(
                        dora.principal,
                        space,
                        base.member.endpoint.now(),
                        rtk_types::defaults::CONSENT_FRESHNESS,
                    )
                    .is_some_and(|p| p.bridge_attachments.contains(&r.view.registration))
            })
    })
    .await;
    base.says(&dora, &client, "hello from Dora").await;
    r.shows("hello from Dora").await;
    // The threshold rises, too: what was approved once stays approved.
    base.set_threshold_at(2, &[&base.carol, &dora]).await;
    assert_eq!(listed(&daemon).await, [r.view.registration]);
    world::seals_as_bridge(&base.member, &base.m, space, base.platform, "from outside").await;
    let bridges = world::bridges_word(base.platform);
    // Dora's daemon checks the bridge's claim by itself.
    world::vouched_as(&dora, space, "from outside", &bridges).await;
    checked_as(&base.carol, &base.c, space, "from outside", &bridges).await;
    worker.shutdown().await;
    daemon.close().await;
    r.close().await;
}

/// How the one who attached the bridge loses their standing.
#[derive(Clone, Copy, PartialEq)]
enum Gone {
    Removed,
    Revoked,
    DeviceRevoked,
}
#[test]
fn the_bridge_stops_when_its_attacher_is_removed() {
    world::on_large_stack(|| attacher_goes(Gone::Removed));
}
#[test]
fn the_bridge_stops_when_its_attacher_is_revoked() {
    world::on_large_stack(|| attacher_goes(Gone::Revoked));
}
#[test]
fn the_bridge_stops_when_the_attaching_device_is_revoked() {
    world::on_large_stack(|| attacher_goes(Gone::DeviceRevoked));
}
/// Nobody detaches anything: the attachment ends with the standing of whoever made it. A revocation
/// stops the bridge before any commit has removed Alice from the space.
async fn attacher_goes(how: Gone) {
    let _serial = SERIAL.lock().await;
    let r = Running::start(&GITHUB).await;
    let (base, space) = (&r.base, r.base.space);
    r.bob_says("while it stands").await;
    r.shows("while it stands").await;
    let before = r.fake.posts().len();
    if how == Gone::Removed {
        base.grant(&base.carol, |rights| {
            rights.insert(rtk_policy::Right::new("space:admin").unwrap());
        })
        .await;
        let removal = base.carol.endpoint.remove_device(space, base.alice.device);
        base.c
            .wait_accepted(removal.await.unwrap(), sdk::WAIT)
            .await
            .unwrap();
        for member in [&base.bob, &base.member] {
            sdk::eventually(&member.endpoint, || async {
                let info = member.endpoint.space_info(space).await.unwrap();
                !info.members.contains(&base.alice.principal)
            })
            .await;
        }
    } else {
        let principal = base.alice.principal;
        let revoke = rtk_broker::wire::RevokeSubmit {
            id: rtk_proto::RevocationId::from_bytes([77; 16]),
            target: match how {
                Gone::DeviceRevoked => rtk_proto::RevocationTarget::Device {
                    principal,
                    device: base.alice.device,
                },
                _ => rtk_proto::RevocationTarget::Principal(principal),
            },
            compromised_since: None,
            requested_at: base.alice.endpoint.now(),
        };
        // The broker ends her session as it takes the revocation, so the answer may not arrive.
        let _ = base
            .a
            .request::<_, rtk_broker::wire::AuthorityAck>(&revoke, Duration::from_secs(5))
            .await;
    }
    r.bob_says("after Alice is gone").await;
    tokio::time::sleep(ROUND).await;
    assert_eq!(r.fake.posts().len(), before, "nothing is posted any more");
    assert!(listed(&r.bob).await.is_empty());
    if how == Gone::Removed {
        r.bridge_is_out().await;
    }
    r.close().await;
}

#[test]
fn a_discord_channel_is_bridged_over_the_gateway_through_drops_and_lost_sessions() {
    world::on_large_stack(discord);
}
async fn discord() {
    let _serial = SERIAL.lock().await;
    let r = Running::start(&DISCORD_CHANNELS).await;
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

    // The server's second channel and a thread are channels of their own at Discord and threads of
    // the space here (PRD §17.6), each of which is answered where it is. A private thread and a
    // channel nobody named stay outside.
    let (thread, private) = ("900000000000000005", "900000000000000006");
    let elsewhere = "900000000000000007";
    let second = known::SECOND_CHANNEL;
    r.fake.has_channel(second, "deploys", 0, None);
    r.fake
        .has_channel(thread, "release 9", 11, Some(known::CHANNEL));
    r.fake
        .has_channel(private, "salaries", 12, Some(known::CHANNEL));
    r.fake.has_channel(elsewhere, "random", 0, None);
    r.fake.says_in(private, "human-1", "for few eyes", false);
    r.fake.says_in(elsewhere, "human-1", "not bridged", false);
    r.fake.says_in(second, "human-1", "deploying", false);
    r.fake.says_in(thread, "human-2", "notes are up", false);
    r.hears("deploying").await;
    r.hears("notes are up").await;
    let bob = &r.base.bob.endpoint;
    for (channel, title, answer) in [
        (second, "Discord channel \"deploys\"", "saw the deploy"),
        (thread, "Discord channel \"release 9\"", "saw the notes"),
    ] {
        let opened = std::sync::Mutex::new(None);
        awaited("Bob to know the channel's thread", || async {
            let threads = bob.threads(r.base.space).await.unwrap();
            *opened.lock().unwrap() = threads
                .into_iter()
                .find(|(_, named)| named == title)
                .map(|(thread, _)| thread);
            opened.lock().unwrap().is_some()
        })
        .await;
        let opened = opened.into_inner().unwrap().unwrap();
        let answered = r.bob_sends_in(opened, answer, &[]).await;
        r.shows(answer).await;
        let place = |post: &rtk_testkit::provider::Posted| post.text.contains(answer);
        let post = r.fake.posts().into_iter().find(place).unwrap();
        assert_eq!(post.to, channel);
        // Its burn finds the post there.
        r.burn(answered).await;
        awaited("the answer to be deleted", || async {
            r.fake
                .posts()
                .into_iter()
                .any(|post| place(&post) && post.deleted)
        })
        .await;
    }
    let texts = r.heard_texts().await;
    assert!(
        !texts
            .iter()
            .any(|text| text == "for few eyes" || text == "not bridged"),
        "{texts:?}"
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
fn a_slack_channel_is_bridged_with_a_token_for_posting_and_one_for_the_socket() {
    world::on_large_stack(slack);
}
async fn slack() {
    let _serial = SERIAL.lock().await;
    let r = Running::start(&SLACK).await;

    // With the bot's token alone the bridge posts, and does not try it at the socket.
    r.fake.fail_next(Fault::RateLimited);
    let message = r.bob_says("standup in <five> & \"ready\"").await;
    r.shows("standup in <five> & \"ready\"").await;
    assert_eq!(r.fake.posts().len(), 1);
    assert_eq!(r.fake.posts()[0].to, known::SLACK_CHANNEL);
    r.fake.slack_says("U0ANN", "on my way", false);
    tokio::time::sleep(ROUND).await;
    assert!(r.heard_texts().await.is_empty());
    assert_eq!(r.fake.sessions().0, 0);

    // The operator names the app-level token, and the running bridge takes it up.
    let socket = r.socket.unwrap();
    completed(
        r.bridge_daemon
            .call::<ops::ConfigSet>(&rtk_api::dto::ConfigDocument {
                toml: format!("[credentials]\nslack-socket = \"{socket}\"\n"),
            })
            .await
            .reply,
    );
    let heard = r.hears("on my way").await;
    assert_eq!(heard["account"]["user"], "U0ANN");

    // Slack tells of the bridge's own post, and sends an event again under another envelope:
    // neither adds anything.
    r.fake.slack_echoes(&r.fake.posts()[0]);
    r.fake.slack_says("U0ANN", "here now", false);
    r.fake.slack_repeats();
    r.hears("here now").await;
    awaited("everything to be acknowledged", || async {
        r.fake.slack_acknowledged().1 == 0
    })
    .await;

    // Slack ends each connection after some hours. What was said meanwhile comes over the next.
    let opened = r.fake.sessions().0;
    r.fake.disconnect(false);
    r.fake
        .slack_says("U0BEN", "said while you were gone", false);
    r.hears("said while you were gone").await;
    assert!(r.fake.sessions().0 > opened);
    assert_eq!(
        r.heard_texts().await,
        ["on my way", "here now", "said while you were gone"]
    );

    // A thread of the channel is a thread of the space, and its answers go back into it (PRD §17.6).
    // One that a member opened here has no counterpart at Slack, and nothing of it goes there.
    let root = r.fake.posts()[0].id.clone();
    r.fake.slack_replies("U0ANN", "about the standup", &root);
    r.hears("about the standup").await;
    r.fake.slack_replies("U0BEN", "me too", &root);
    r.hears("me too").await;
    let bob = &r.base.bob.endpoint;
    let mut opened = None;
    awaited("Bob to know the thread", || async {
        bob.threads(r.base.space)
            .await
            .unwrap()
            .iter()
            .any(|(_, title)| title.starts_with("Slack thread"))
    })
    .await;
    for (thread, title) in bob.threads(r.base.space).await.unwrap() {
        if title.starts_with("Slack thread") {
            assert!(opened.replace(thread).is_none(), "one thread for both");
        }
    }
    let opened = opened.unwrap();
    let answers = bob.history(r.base.space).await.unwrap();
    assert_eq!(
        answers
            .iter()
            .filter(|row| row.kind == rtk_types::Kind::External && row.thread == opened)
            .count(),
        2
    );
    let aside = bob
        .create_thread(r.base.space, "members only".into())
        .await
        .unwrap();
    r.bob_sends_in(aside, "not for Slack", &[]).await;
    r.bob_sends_in(
        opened,
        "in ten minutes",
        &[("agenda.txt", "text/plain", b"one")],
    )
    .await;
    r.shows("in ten minutes").await;
    r.bob_says("back in the channel").await;
    r.shows("back in the channel").await;
    let posts = r.fake.posts();
    let thread_of = |text: &str| {
        let post = posts.iter().find(|post| post.text.starts_with(text));
        post.unwrap().thread.clone()
    };
    assert_eq!(thread_of("in ten minutes"), Some(root.clone()));
    assert_eq!(thread_of("agenda.txt"), Some(root));
    assert_eq!(thread_of("back in the channel"), None);
    assert!(!posts.iter().any(|post| post.text.contains("not for Slack")));
    // Bob takes his words back from the bridge in that thread alone (PRD §12.9: "per scope and per
    // attachment"). That holds for what his message itself still allows, and nowhere else.
    let mut narrowed = bob.consent_for_narrowing().await.unwrap();
    let denied = narrowed.rules.iter().find_map(|rule| {
        let target = rule.bridge()?.clone();
        rtk_proto::ConsentRule::new(
            rtk_proto::ConsentSubject::ViaBridge,
            rtk_proto::ConsentAction::Derivatives,
            rtk_proto::ConsentDecision::Deny,
            None,
            rtk_proto::ConsentScope::Thread(r.base.space, opened),
            None,
            false,
            Some(target),
            None,
        )
        .ok()
    });
    narrowed.rules.push(denied.expect("Bob opted in"));
    narrowed.base_version = Some(narrowed.version);
    narrowed.version += 1;
    narrowed.issued_at = bob.now();
    bob.narrow_consent(narrowed).await.unwrap();
    for (thread, crosses) in [(None, true), (Some(opened), false)] {
        let policy = bob.default_derivative_policy(r.base.space, thread).await;
        let named = !policy.unwrap().bridge_platforms.is_empty();
        assert_eq!(named, crosses, "{thread:?}");
    }
    r.bob_sends_in(opened, "stays in the space", &[]).await;
    r.bob_says("still in the channel").await;
    r.shows("still in the channel").await;
    assert!(
        !r.fake
            .posts()
            .iter()
            .any(|post| post.text.contains("stays in the space"))
    );

    // 8,001 ampersands expand to 40,005 characters on the wire.
    r.bob_says(&"&".repeat(8001)).await;
    r.shows(rtk_bridges::outbound::WITHHELD_PLACEHOLDER).await;

    // Files go both ways with the bot's token.
    r.bob_sends("the plan", &[("plan.txt", "text/plain", b"step one")])
        .await;
    r.shows("plan.txt").await;
    r.fake.slack_sends(
        "U0ANN",
        "the answer",
        false,
        Some(("a.txt", "text/plain", b"yes")),
    );
    r.hears("the answer").await;
    assert_eq!(r.file_with("the answer", 3).await, b"yes");

    // Bob links his account; the code is said to him alone, and what he says carries his name.
    r.links_bob(known::TEAM, "U0BOB", "D0BOB").await;
    r.fake.slack_says("U0BOB", "this is Bob", false);
    let heard = r.hears("this is Bob").await;
    assert_eq!(
        heard["trust"]["Linked"]["principal"],
        serde_json::to_value(r.base.bob.principal).unwrap()
    );
    r.fake.slack_command("U0BOB", "/deploy", "web");
    awaited("the proposal to reach Bob", || async {
        r.heard()
            .await
            .iter()
            .any(|message| message["operation"]["name"] == "deploy")
    })
    .await;

    r.burn(message).await;
    awaited("the message to be deleted", || async {
        r.fake.posts()[0].deleted
    })
    .await;
    // Whoever has just heard something waits at the socket for more, and there the end finds it.
    r.fake.slack_says("U0ANN", "last words", false);
    r.hears("last words").await;
    r.detach().await;
    r.close().await;
}

#[test]
fn slack_calls_a_bridge_that_can_open_no_connection() {
    world::on_large_stack(slack_calls);
}
async fn slack_calls() {
    let _serial = SERIAL.lock().await;
    let r = Running::start(&SLACK_HTTP).await;
    // Entering the address at Slack: it asks whether whoever answers there can read this.
    let asked = serde_json::json!({"type": "url_verification", "challenge": "read-me-back"});
    let asked = r.fake.slack_request(&asked.to_string(), seconds());
    assert_eq!(r.delivers(&asked).await, 200);
    let (_, answer) = asked.answered(&r.ca, &r.url).await;
    assert!(answer.contains("read-me-back"), "{answer}");

    let event = |id: &str, event: serde_json::Value| {
        serde_json::json!({
            "type": "event_callback", "team_id": known::TEAM, "event_id": id,
            "event_time": seconds(), "event": event,
        })
        .to_string()
    };
    let said = event(
        "Ev1",
        serde_json::json!({"type": "message", "channel_type": "channel", "user": "U0ANN",
            "channel": known::SLACK_CHANNEL, "ts": "1700000001.000100", "text": "on my way"}),
    );
    let mut forged = r.fake.slack_request(&said, seconds());
    forged.body = said.replace("on my way", "stay home").into_bytes();
    assert_eq!(r.delivers(&forged).await, 401);
    let old = r.fake.slack_request(&said, seconds() - 600);
    assert_eq!(r.delivers(&old).await, 401);
    assert_eq!(
        r.delivers(&r.fake.slack_request(&said, seconds())).await,
        200
    );
    assert_eq!(
        r.hears("on my way").await["account"]["user"],
        "U0ANN".to_owned()
    );
    // Slack sends an event again under a new signature, and tells of edits. Neither says anything.
    assert_eq!(
        r.delivers(&r.fake.slack_request(&said, seconds())).await,
        200
    );
    let edited = event(
        "Ev2",
        serde_json::json!({"type": "message", "subtype": "message_changed",
            "channel": known::SLACK_CHANNEL, "ts": "1700000002.000100",
            "message": {"user": "U0ANN", "ts": "1700000001.000100", "text": "not on my way"}}),
    );
    assert_eq!(
        r.delivers(&r.fake.slack_request(&edited, seconds())).await,
        200
    );

    // Whoever uses a command is told at once that nothing has run, and it becomes a proposal.
    let command = format!(
        "team_id={}&channel_id={}&user_id=U0ANN&command=%2Fdeploy&text=web&trigger_id=1",
        known::TEAM,
        known::SLACK_CHANNEL
    );
    let command = r.fake.slack_request(&command, seconds());
    let (status, answer) = command.answered(&r.ca, &r.url).await;
    assert_eq!(status, 200);
    let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(answer["response_type"], "ephemeral");
    assert!(answer["text"].as_str().unwrap().contains("Nothing has run"));
    awaited("the proposal to reach the space", || async {
        r.heard()
            .await
            .iter()
            .any(|message| message["operation"]["name"] == "deploy")
    })
    .await;
    let texts = r.heard_texts().await;
    assert_eq!(
        texts.iter().filter(|text| *text == "on my way").count(),
        1,
        "{texts:?}"
    );
    assert!(!texts.iter().any(|text| text.contains("not on my way")));
    assert_eq!(r.fake.sessions().0, 0, "no socket was opened");
    r.close().await;
}

#[test]
fn discord_calls_a_bridge_that_can_open_no_connection() {
    world::on_large_stack(discord_calls);
}
async fn discord_calls() {
    let _serial = SERIAL.lock().await;
    let r = Running::start(&DISCORD_HTTP).await;
    // Entering the address at Discord: it takes only one that knows its signature from another.
    let ping = r
        .fake
        .discord_request(&serde_json::json!({"type": 1}), seconds());
    assert_eq!(r.delivers(&ping).await, 200);
    assert_eq!(ping.answered(&r.ca, &r.url).await.1, r#"{"type":1}"#);
    let mut forged = ping.clone();
    forged.body = br#"{"type":1 }"#.to_vec();
    assert_eq!(r.delivers(&forged).await, 401);

    let typing = serde_json::json!({
        "id": "900000000000000010", "type": 4, "guild_id": known::GUILD,
        "channel_id": known::CHANNEL, "member": {"user": {"id": "human-1"}},
        "data": {"name": "deploy", "options": []},
    });
    let typing = r.fake.discord_request(&typing, seconds());
    assert_eq!(
        typing.answered(&r.ca, &r.url).await.1,
        r#"{"data":{"choices":[]},"type":8}"#
    );
    let used = serde_json::json!({
        "id": "900000000000000011", "type": 2, "guild_id": known::GUILD,
        "channel_id": known::CHANNEL, "member": {"user": {"id": "human-1"}},
        "data": {"name": "deploy", "options": [{"name": "service", "type": 3, "value": "web"}]},
    });
    let used = r.fake.discord_request(&used, seconds());
    for _ in 0..2 {
        let (status, answer) = used.answered(&r.ca, &r.url).await;
        assert_eq!(status, 200);
        let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(answer["type"], 4);
        assert!(
            answer["data"]["content"]
                .as_str()
                .unwrap()
                .contains("Nothing has run")
        );
    }
    let proposed = || async {
        r.heard()
            .await
            .iter()
            .filter(|message| message["operation"]["name"] == "deploy")
            .count()
    };
    awaited("the proposal to reach the space", || async {
        proposed().await > 0
    })
    .await;
    tokio::time::sleep(ROUND).await;
    assert_eq!(proposed().await, 1, "a repeat is the same proposal");
    assert_eq!(r.fake.sessions().0, 0, "no gateway session was opened");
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

    let photo: &[u8] = b"a photo of the van";
    let pictured = r
        .bob_sends(
            "this one",
            &[
                ("van.png", "image/png", photo),
                ("plan.zip", "application/zip", b"plans"),
            ],
        )
        .await;
    r.shows("this one").await;
    if terms.provider == Provider::Twilio {
        // Twilio takes no file: it fetches each from the bridge, once it has taken the message. It
        // would refuse the message over a kind it does not carry, so that one stays behind and the
        // text says so.
        let post = r.fake.posts().last().unwrap().clone();
        assert_eq!(post.files, 1);
        assert!(
            post.text.contains("open it in a native client"),
            "{}",
            post.text
        );
        awaited("the provider to fetch the picture", || async {
            !r.fake.fetched().is_empty()
        })
        .await;
        let got = r.fake.fetched()[0].clone();
        assert_eq!((got.status, got.media_type.as_str()), (200, "image/png"));
        assert_eq!(got.bytes, photo);
        assert!(got.url.starts_with(&r.url), "{}", got.url);
        assert_eq!(
            r.fake.fetch(&got.url).await.bytes,
            photo,
            "as often as it likes"
        );
        let guess = format!("{}/{}", got.url.rsplit_once('/').unwrap().0, "A".repeat(43));
        assert_eq!(r.fake.fetch(&guess).await.status, 404);
        // Burned, it is no longer to be had from the bridge.
        r.burn(pictured).await;
        awaited("the picture to be withdrawn", || async {
            r.fake.fetch(&got.url).await.status == 404
        })
        .await;
        awaited("its bytes to leave the bridge's disk", || async {
            r.kept_files() == 0
        })
        .await;
    } else {
        assert_eq!(r.fake.posts().last().unwrap().files, 2);
    }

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

    let mut burned_later = None;
    if terms.provider == Provider::Twilio {
        for text in ["the gate", "the yard"] {
            let sent = r.bob_sends(text, &[("p.png", "image/png", photo)]).await;
            r.shows(text).await;
            burned_later = burned_later.or(Some(sent));
        }
        assert_eq!(r.kept_files(), 2);
    }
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
    // While it waits, a burn still takes the picture off the bridge's disk, and so does the end of
    // the attachment, after which no pass of it runs.
    if let Some(burned) = burned_later {
        r.burn(burned).await;
        awaited("the burned picture to leave the disk", || async {
            r.kept_files() == 1
        })
        .await;
        r.detach().await;
        awaited("the other to leave it with the attachment", || async {
            r.kept_files() == 0
        })
        .await;
    }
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
    // Teams has no request that removes a file, and whoever burns one is told so.
    let filed = r
        .bob_sends("the minutes", &[("m.txt", "text/plain", b"minutes")])
        .await;
    r.shows("the minutes").await;
    let first = r.burns(filed).await;
    assert!(first.statement.contains("does not remove files"));
    let told = r.copy_becomes(filed, BurnCopyState::Requested).await;
    assert!(told.contains("so they stay there"), "{told}");
    r.detach().await;
    r.close().await;
}

/// The owner of `daemon` writes `text` in `space` and says nothing of where it may go.
async fn writes(daemon: &Daemon, space: SpaceId, text: &str) {
    let mut key = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut key);
    let mut request: serde_json::Value = serde_json::from_str::<serde_json::Value>(include_str!(
        "../../rtk-api/tests/golden/requests.json"
    ))
    .unwrap()["message.send"]
        .take();
    request["space"] = serde_json::json!(space);
    request["text"] = text.into();
    request["idempotency_key"] = serde_json::json!(rtk_types::RequestId::from_bytes(key));
    assert!(request["derivative_policy"].is_null());
    let sent = daemon
        .call::<ops::MessageSend>(&serde_json::from_value(request).unwrap())
        .await
        .reply;
    assert!(
        matches!(
            sent,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                }
        ),
        "{sent:?}"
    );
}

async fn bobs_pair(r: &Running) -> SpaceId {
    world::until(&r.base.bob.endpoint, || async {
        for space in r.base.bob.endpoint.spaces().await.ok()? {
            let info = r.base.bob.endpoint.space_info(space).await.ok()?;
            if matches!(info.kind, rtk_sdk::SpaceKind::BridgedPair { .. }) {
                return Some(space);
            }
        }
        None
    })
    .await
}

async fn pair_hears(endpoint: &rtk_sdk::Endpoint, space: SpaceId, text: &str) -> bool {
    for row in endpoint.history(space).await.unwrap() {
        if let Ok(view) = endpoint.visible_message(row.message).await
            && let rtk_proto::Payload::External(data) = view.payload
            && serde_json::from_slice::<serde_json::Value>(&data.content).unwrap()["text"] == text
        {
            return true;
        }
    }
    false
}

const CHOOSE: &str = "Start your message with “to name@org” to choose a conversation.";

/// A person texts the bridge's number to talk to Bob: a bridged pair opens, and what the two say
/// goes only between them, while the bridge's other conversation goes on (PRD §17.6 "Start
/// talking").
#[test]
fn a_text_to_the_bridge_starts_a_conversation_with_a_member() {
    world::on_large_stack(start_talking);
}
/// A little more than what the log said of a member stays current.
const HALF_AN_HOUR: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(31);
/// A world that starts in the past, and whose clock is right once that time has passed in it.
struct HalfAnHourAgo(world::OffsetClock);
impl rtk_env::Clock for HalfAnHourAgo {
    fn now(&self) -> rtk_types::Timestamp {
        let ahead = rtk_env::Clock::now(&self.0).as_millis();
        rtk_types::Timestamp::from_millis(ahead - HALF_AN_HOUR.as_millis())
    }
}
async fn start_talking() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let r = Running::start_on(Arc::new(HalfAnHourAgo(clock.clone())), &TELNYX, false).await;
    let caller = "+15550100055";
    // Bob gets another name after the bridge has met him, and only the log says so.
    let robert = "robert@test.example";
    let own = r.base.bob.endpoint.identity().await.unwrap();
    let active = rtk_kt::HandleStatus::Active;
    let pki = &r.base.world.pki;
    pki.kt_named(own.certificate.statement, robert, active);
    r.base.pass_time(&clock, HALF_AN_HOUR).await;
    // The bridge says what it will create to the one who asked, before it creates it.
    let attempt = std::cell::Cell::new(0);
    awaited("the caller to be told", || async {
        attempt.set(attempt.get() + 1);
        let event = format!("TALK1-{}", attempt.get());
        let ask = format!("talk {robert}");
        let ask = r
            .fake
            .text_message(&r.url, &event, caller, &ask, &[], seconds());
        assert_eq!(r.delivers(&ask).await, 200);
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        r.fake
            .posts()
            .iter()
            .any(|post| post.to == caller && post.text.contains("Bridged conversation"))
    })
    .await;
    // Bob's own consent answers through his daemon's worker, and he joins the pair.
    let pair = bobs_pair(&r).await;
    let hello = r
        .fake
        .text_message(&r.url, "TALK2", caller, "is this Bob?", &[], seconds());
    assert_eq!(r.delivers(&hello).await, 200);
    awaited("Bob to hear the caller in their own space", || {
        pair_hears(&r.base.bob.endpoint, pair, "is this Bob?")
    })
    .await;
    // Bob opted in to every bridge of this operator there, so his plain answer reaches the caller.
    let texted = |to: &'static str, text: &'static str| {
        let fake = &r.fake;
        move || async move {
            fake.posts()
                .iter()
                .any(|post| post.to == to && post.text.contains(text))
        }
    };
    writes(&r.bob, pair, "yes, it is").await;
    awaited(
        "the caller to read Bob's answer",
        texted(caller, "yes, it is"),
    )
    .await;

    // Carol opted in to nothing, and asks about whoever contacts her. The bridged conversation she is
    // offered says where her words would go, and to accept it is her opt-in, for it alone.
    let (carol, pki) = (&r.base.carol, &r.base.world.pki);
    let asks = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::Anyone,
        rtk_proto::ConsentAction::Contact,
        rtk_proto::ConsentDecision::Ask,
        None,
        rtk_proto::ConsentScope::Global,
        Some(
            pki.now()
                .saturating_add(rtk_types::DurationMs::from_days(29)),
        ),
        false,
        None,
        None,
    )
    .unwrap();
    let kept = [
        rtk_proto::ConsentAction::Admission,
        rtk_proto::ConsentAction::Dispatch,
        rtk_proto::ConsentAction::Wake,
    ];
    carol.narrow_consent(pki, vec![asks], &kept).await;
    let carols = Daemon::start_for(&r.base, carol, r.base.c.clone()).await;
    // Carol is served as a named local agent. No separate bridge worker runs for her.
    r.alice
        .context
        .agents
        .adopt(
            carols.context.endpoint().unwrap(),
            carols.context.state_dir.clone(),
        )
        .await;
    let carols_worker =
        rtkd_core::agent_services::AgentServices::start(r.alice.context.clone(), r.custody.gate());
    let other = caller;
    let ask = format!("talk {}", world::CAROL_HANDLE);
    let ask = r
        .fake
        .text_message(&r.url, "TALK3", other, &ask, &[], seconds());
    assert_eq!(r.delivers(&ask).await, 200);
    let held = world::until(&carol.endpoint, || async {
        let held = completed(
            carols
                .call::<ops::AirlockList>(&Default::default())
                .await
                .reply,
        );
        held.held.into_iter().next()
    })
    .await;
    let proposal = completed(
        carols
            .call::<ops::ProposalGet>(&rtk_api::dto::ProposalRequest {
                proposal: held.proposal,
            })
            .await
            .reply,
    )
    .proposal
    .decode()
    .unwrap();
    let shown = rtk_sdk::render_proposal(&proposal).unwrap().text;
    for part in [
        other,
        "SMS",
        "What you write there is sent to",
        "can stay there after a burn",
        "for this conversation alone",
    ] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    confirm(&carols, carol, held.proposal).await;
    let theirs = held.space;
    awaited("Carol to join", || async {
        carol.endpoint.space_info(theirs).await.is_ok()
    })
    .await;
    writes(&carols, theirs, "Carol here").await;
    awaited("the same caller to read it", texted(other, "Carol here")).await;
    // Both pairs are open on this number. Refuse before queuing any text.
    let ambiguous = r.fake.text_message(
        &r.url,
        "TALK4",
        caller,
        "which conversation?",
        &[],
        seconds(),
    );
    assert_eq!(r.delivers(&ambiguous).await, 200);
    awaited("a private choice prompt", texted(caller, CHOOSE)).await;
    assert!(
        r.fake
            .posts()
            .iter()
            .any(|post| post.to == caller && post.text == CHOOSE)
    );
    let chosen = r.fake.text_message(
        &r.url,
        "TALK5",
        caller,
        &format!("to {robert} just for you"),
        &[],
        seconds(),
    );
    assert_eq!(r.delivers(&chosen).await, 200);
    awaited("the named counterpart to hear the reply", || {
        pair_hears(&r.base.bob.endpoint, pair, "just for you")
    })
    .await;
    // She takes it back, and what she writes afterwards does not reach the phone.
    let version = completed(
        carols
            .call::<ops::ConsentList>(&Default::default())
            .await
            .reply,
    )
    .version;
    let withdrawn = carols
        .call::<ops::ConsentWithdraw>(&rtk_api::dto::ConsentNarrowRequest {
            base_version: version,
            changes: vec![rtk_api::dto::ConsentNarrowChange::WithdrawBridge {
                target: rtk_proto::BridgeTarget::Platform {
                    platform: Platform::Sms.name().into(),
                    operator: OPERATOR.into(),
                },
                scope: rtk_proto::ConsentScope::Space(theirs),
            }],
        })
        .await
        .reply;
    assert!(
        matches!(
            withdrawn,
            Reply::Reported {
                outcome: Outcome::DurablyQueued,
                ..
            }
        ),
        "{withdrawn:?}"
    );
    writes(&carols, theirs, "for nobody's phone").await;
    awaited(
        "the placeholder",
        texted(other, rtk_bridges::outbound::WITHHELD_PLACEHOLDER),
    )
    .await;
    assert!(
        !r.posted()
            .iter()
            .any(|text| text.contains("nobody's phone"))
    );
    carols_worker.shutdown().await;
    carols.close().await;

    // Nothing of it reached the space the bridge mirrors.
    assert!(r.heard().await.is_empty());
    let there = r
        .fake
        .text_message(&r.url, "MSG1", PHONE, "still me", &[], seconds());
    assert_eq!(r.delivers(&there).await, 200);
    r.hears("still me").await;
    for space in [pair, theirs] {
        assert!(!pair_hears(&r.base.member.endpoint, space, "which conversation?").await);
    }
    assert!(!pair_hears(&r.base.member.endpoint, theirs, "just for you").await);
    r.close().await;
}

/// PRD §17.5, §17.6: a bridge posts with a credential that only a custodian on another machine
/// holds. Where the custodian it is configured with was set up for another bridge, it serves
/// nothing, even though the credential would still work.
#[cfg(feature = "remote-custodian")]
#[test]
fn a_bridge_posts_through_the_remote_custodian_that_names_it_and_through_no_other() {
    world::on_large_stack(remote_custodian);
}
#[cfg(feature = "remote-custodian")]
async fn remote_custodian() {
    let _serial = SERIAL.lock().await;
    let mut r = Running::start_held_elsewhere(&TELEGRAM).await;
    r.bob_says("from another machine").await;
    r.shows("from another machine").await;

    r.service.shutdown().await;
    let origins = [r.fake.url(), r.fake.media_url()];
    let others = Custody::claiming(CustodianClass::Sc1, &r.ca, &origins).await;
    let another = rtk_types::PrincipalId::from_bytes([9; 16]);
    others
        .custodian
        .serve_only(served(&TELEGRAM, another, &origins));
    r.service = serve_remotely(&r.bridge_daemon, &others, &r.custody, &r.role).await;
    r.bob_says("waits for its own custodian").await;
    tokio::time::sleep(ROUND).await;
    assert_eq!(r.posted(), ["from another machine"]);

    r.service.shutdown().await;
    r.service = serve_remotely(&r.bridge_daemon, &r.custody, &r.custody, &r.role).await;
    r.shows("waits for its own custodian").await;
    r.close().await;
    others.close().await;
}

/// PRD §7.6, §7.11, §17.5. The server replaces its key. The custodian on another machine knows the
/// server by the key before, and the bridge shows it the signed change with its next post.
#[cfg(feature = "remote-custodian")]
#[test]
fn a_bridge_posts_through_the_remote_custodian_after_the_server_changed_its_key() {
    world::on_large_stack(remote_custodian_and_a_new_server_key);
}
#[cfg(feature = "remote-custodian")]
async fn remote_custodian_and_a_new_server_key() {
    let _serial = SERIAL.lock().await;
    let mut r = Running::start_held_elsewhere(&TELEGRAM).await;
    let known = r.base.member.endpoint.secret_sequencer_key();
    r.custody.custodian.pin_feed(known).unwrap();
    r.bob_says("under the first key").await;
    r.shows("under the first key").await;

    let (old, line) = r.base.world.change_keys().await;
    assert_eq!(old, known);
    // The members' operators hand over the change, as their log names independent witnesses. Nobody
    // visits the custodian.
    for member in [&r.base.alice, &r.base.bob, &r.base.carol, &r.base.member] {
        let endpoint = &member.endpoint;
        endpoint
            .take_server_changes(old, line.clone())
            .await
            .unwrap();
    }
    r.bob_says("under the second key").await;
    r.shows("under the second key").await;
    r.close().await;
}

#[test]
fn a_telegram_group_is_bridged_both_ways_and_survives_what_telegram_does() {
    world::on_large_stack(telegram);
}
async fn telegram() {
    let _serial = SERIAL.lock().await;
    let r = Running::start(&TELEGRAM).await;
    let group: i64 = known::TELEGRAM_CHAT.parse().unwrap();
    awaited("the bridge to read the bot's updates", || async {
        r.fake.telegram_reads() > 0
    })
    .await;

    // Out: a limited call posts nothing, and the message is posted later. Telegram would tell
    // whoever is called @here; a mirrored text calls nobody.
    r.fake.fail_next(Fault::RateLimited);
    let message = r.bob_says("standup in five @here").await;
    r.shows("standup in five @\u{200b}here").await;
    assert_eq!(r.fake.posts().len(), 1);
    assert_eq!(r.fake.posts()[0].to, known::TELEGRAM_CHAT);

    // In: someone answers, while another program holds the bot for a moment.
    r.fake.telegram_conflicts();
    r.fake.telegram_says(group, 41, "on my way");
    let heard = r.hears("on my way").await;
    assert_eq!(heard["account"]["user"], "41");
    assert_eq!(heard["account"]["workspace"], "telegram");
    assert_eq!(heard["trust"], "BridgeAsserted");
    // The same update again, though it was confirmed; and a chat this bridge does not serve.
    r.fake.telegram_repeats_last();
    r.fake.telegram_says(-77, 41, "elsewhere");
    // A photo comes in its largest size, with what was written under it.
    r.fake
        .telegram_sends(group, 42, true, "the site today", b"large photo");
    let heard = r.hears("the site today").await;
    assert_eq!(heard["attachment_refusals"], serde_json::json!([]));
    assert_eq!(heard["attachment_urls"].as_array().unwrap().len(), 1);
    assert_eq!(r.file_with("the site today", 11).await, b"large photo");
    // Each four-character unit grows to five. The last character is multibyte.
    let boundary = format!("{}🚀", "@ab ".repeat(819));
    let rendered = format!("{}🚀", "@\u{200b}ab ".repeat(819));
    r.bob_says(&boundary).await;
    r.shows(&rendered).await;
    r.bob_says(&format!("{boundary}!")).await;
    r.shows(rtk_bridges::outbound::WITHHELD_PLACEHOLDER).await;
    assert!(!r.posted().contains(&format!("{rendered}!")));
    // An answer lost after Telegram took the message: it is posted again, which is a nuisance, and
    // Telegram never tells a bot its own words.
    r.fake.fail_next(Fault::LostAnswer);
    r.bob_says("rolling back").await;
    awaited("the post to be settled", || async {
        r.posted()
            .iter()
            .filter(|text| *text == "rolling back")
            .count()
            == 2
    })
    .await;
    // A file follows the words about it, under its own name.
    let plan = r
        .bob_sends("the plan", &[("pl\"an.pdf", "application/pdf", b"%PDF")])
        .await;
    r.shows("pl_an.pdf").await;
    let texts = r.posted();
    let at = |wanted: &str| texts.iter().position(|text| text == wanted).unwrap();
    assert!(at("the plan") < at("pl_an.pdf"));
    assert_eq!(
        r.fake.received_files(),
        [("pl_an.pdf".to_owned(), b"%PDF".to_vec())]
    );
    r.burned_with_its_file(
        plan,
        "the plan",
        "pl_an.pdf",
        "The request covers its files",
    )
    .await;

    // The group becomes a supergroup and has another number from then on. Telegram refuses a post
    // to the old one and says where the group is; what is said there is still this conversation.
    let moved: i64 = -1009000000999;
    r.fake.telegram_moves(group, moved);
    r.bob_says("still with us").await;
    r.shows("still with us").await;
    assert_eq!(r.fake.posts().last().unwrap().to, moved.to_string());
    r.fake.telegram_says(moved, 41, "still here");
    r.hears("still here").await;
    assert_eq!(
        r.heard_texts().await,
        ["on my way", "the site today", "still here"]
    );

    // A bot cannot write first to someone who never opened it, so Bob opens it; it tells him what
    // he can say. Then the link code goes to him alone, and his words carry his principal.
    r.fake.telegram_says(9001, 9001, "/start");
    awaited("the bot to answer", || async {
        r.fake
            .posts()
            .iter()
            .any(|post| post.to == "9001" && post.text.contains("Say `talk name"))
    })
    .await;
    r.links_bob("telegram", "9001", "9001").await;
    r.fake.telegram_says(moved, 9001, "this is Bob");
    let heard = r.hears("this is Bob").await;
    assert_eq!(
        heard["trust"]["Linked"]["principal"],
        serde_json::to_value(r.base.bob.principal).unwrap()
    );
    // A command names its bot in a group with several. It is a proposal; one for another bot is
    // only words.
    r.fake
        .telegram_says(moved, 41, &format!("/deploy@{} web", known::TELEGRAM_BOT));
    r.fake.telegram_says(moved, 41, "/deploy@other_bot web");
    r.hears("/deploy@other_bot web").await;
    let operations: Vec<_> = r
        .heard()
        .await
        .iter()
        .filter(|message| !message["operation"].is_null())
        .map(|message| message["operation"]["args"]["text"].clone())
        .collect();
    assert_eq!(operations, ["web"]);
    let asked = r.proposed(&r.alice, "telegram:telegram/41").await;
    assert!(r.requests().await.is_empty(), "asked, and not run");
    // It runs with the rights of the one who confirms it, so she needs the right to deploy.
    r.base
        .grant(&r.base.alice, |rights| {
            rights.insert(rtk_policy::Right::new("deploy").unwrap());
        })
        .await;
    let _: Committed = completed(r.decides(&r.alice, &r.base.alice, &asked).await);
    awaited("the operation to be asked for", || async {
        r.requests().await == [(r.base.alice.principal, "deploy".to_owned())]
    })
    .await;
    // A week later Telegram counts its updates from somewhere below. Nothing goes unheard.
    r.fake.telegram_counts_anew();
    for text in ["after a quiet week", "and another"] {
        r.fake.telegram_says(moved, 41, text);
        r.hears(text).await;
    }
    // Whoever presses a button is told at once that nothing has run.
    let press = r.fake.telegram_presses(&r.fake.posts()[0], 41, "deploy");
    awaited("the button to be answered", || async {
        r.fake
            .telegram_told(&press)
            .is_some_and(|told| told.contains("Nothing has run"))
    })
    .await;
    // And it is the proposal they were told of, though the button is under the bridge's own post.
    awaited("the press to be heard", || async {
        r.heard().await.iter().any(|message| {
            message["operation"]["name"] == "telegram.action"
                && message["operation"]["args"]["data"] == "deploy"
        })
    })
    .await;

    r.burn(message).await;
    awaited("the message to be deleted", || async {
        r.fake.posts()[0].deleted
    })
    .await;
    r.burned_unsent().await;
    r.detach().await;
    r.close().await;
}

#[test]
fn a_matrix_room_is_bridged_both_ways_and_survives_what_a_homeserver_does() {
    world::on_large_stack(matrix);
}
async fn matrix() {
    let _serial = SERIAL.lock().await;
    let r = Running::start(&MATRIX).await;
    let room = known::MATRIX_ROOM;
    let (ann, ben) = ("@ann:matrix.example", "@ben:other.example");
    r.fake.fail_next(Fault::RateLimited);
    let message = r.bob_says("the build is green").await;
    r.shows("the build is green").await;
    assert_eq!(r.fake.posts().len(), 1);
    assert_eq!(r.fake.posts()[0].to, room);
    // The homeserver shows the bridge its own words too, and the room's past is not repeated.
    let first = r.fake.matrix_says(room, ann, "ship it");
    let heard = r.hears("ship it").await;
    assert_eq!(heard["account"]["user"], ann);
    assert_eq!(heard["account"]["workspace"], known::HOMESERVER);
    assert_eq!(heard["trust"], "BridgeAsserted");
    assert_eq!(heard["attachment_urls"], serde_json::json!([]));
    // An answer lost after the event was taken: sent again it is the same event, not another.
    r.fake.fail_next(Fault::LostAnswer);
    r.bob_says("rolling back").await;
    r.shows("rolling back").await;
    r.bob_says("rolled back").await;
    r.shows("rolled back").await;
    assert_eq!(
        r.posted(),
        ["the build is green", "rolling back", "rolled back"]
    );

    // An edit, another bot's notice, an encrypted event and a redacted one add nothing.
    r.fake.matrix_event(
        room,
        ann,
        "m.room.message",
        serde_json::json!({
            "msgtype": "m.text", "body": "* ship it not",
            "m.relates_to": {"rel_type": "m.replace", "event_id": first},
        }),
    );
    r.fake.matrix_event(
        room,
        "@bot:matrix.example",
        "m.room.message",
        serde_json::json!({"msgtype": "m.notice", "body": "beep"}),
    );
    r.fake.matrix_event(
        room,
        ann,
        "m.room.encrypted",
        serde_json::json!({"ciphertext": "x"}),
    );
    r.fake
        .matrix_event(room, ann, "m.room.message", serde_json::json!({}));
    // The room says more at once than one sync tells. All of it arrives, in order.
    let burst: Vec<String> = (0..130).map(|n| format!("line {n}")).collect();
    for line in &burst {
        r.fake.matrix_says(room, ben, line);
    }
    r.hears("line 129").await;
    assert!(r.fake.matrix_gaps_read() > 40, "the gap was read back");
    let heard = r.heard_texts().await;
    assert_eq!(heard[0], "ship it");
    assert_eq!(
        heard[1..],
        burst[..],
        "nothing is lost, repeated or reordered"
    );

    // A picture with a caption, then a file the other way.
    r.fake
        .matrix_sends(room, ann, "the site today", b"a picture");
    let heard = r.hears("the site today").await;
    assert_eq!(heard["attachment_refusals"], serde_json::json!([]));
    assert_eq!(heard["attachment_urls"].as_array().unwrap().len(), 1);
    assert_eq!(r.file_with("the site today", 9).await, b"a picture");
    let plan = r
        .bob_sends("the plan", &[("plan.pdf", "application/pdf", b"%PDF")])
        .await;
    r.shows("plan.pdf").await;
    assert_eq!(
        r.fake.received_files(),
        [("plan.pdf".to_owned(), b"%PDF".to_vec())]
    );
    r.burned_with_its_file(plan, "the plan", "plan.pdf", "homeserver may keep")
        .await;

    // Restored from a backup, the homeserver knows none of the positions it gave out. The bridge
    // starts anew, and what it already took in is not taken in again.
    let before = r.heard_texts().await.len();
    r.fake.matrix_forgets_positions();
    tokio::time::sleep(ROUND).await;
    r.fake.matrix_says(room, ann, "after the restore");
    r.hears("after the restore").await;
    assert_eq!(r.heard_texts().await.len(), before + 1);

    let visitors = r.fake.matrix_busy_invitations(17);
    awaited(
        "every invitation retried after a temporary refusal",
        || async {
            visitors
                .iter()
                .all(|user| r.fake.matrix_room_of(user).is_some())
        },
    )
    .await;
    let waiting = r.fake.matrix_room_of(&visitors[0]).unwrap();
    r.fake.matrix_state_unavailable(&waiting, true);
    r.fake.matrix_says(
        &waiting,
        &visitors[0],
        &format!("talk {}", world::BOB_HANDLE),
    );
    r.fake.matrix_says(room, ann, "other rooms still advance");
    r.hears("other rooms still advance").await;
    r.fake.matrix_state_unavailable(&waiting, false);
    awaited(
        "private request retained across a failed state read",
        || async {
            r.fake
                .posts()
                .iter()
                .any(|p| p.to == waiting && p.text.contains("Bridged conversation"))
        },
    )
    .await;

    // Mallory's server claims that Bob opened rooms: one she is in, one she made and left, one
    // that anybody can read. The bridge looks, and leaves; nothing meant for Bob goes to them. One
    // that is never answered does not hold up the others.
    let bob = "@bob:matrix.example";
    let (traps, silent) = r.fake.matrix_sets_traps("@mallory:evil.example", bob);
    awaited("the bridge to leave the rooms", || async {
        traps.iter().all(|trap| r.fake.matrix_left(trap))
    })
    .await;
    // Bob links his account: the code goes to a room of his own, which the bridge opens for him.
    r.links_bob_in(known::HOMESERVER, bob, |fake| {
        fake.matrix_room_of(bob).expect("a room for Bob alone")
    })
    .await;
    let kept_from =
        |post: &rtk_testkit::provider::Posted| post.to != silent && !traps.contains(&post.to);
    assert!(r.fake.posts().iter().all(kept_from));
    r.fake.matrix_says(room, bob, "this is Bob");
    let heard = r.hears("this is Bob").await;
    assert_eq!(
        heard["trust"]["Linked"]["principal"],
        serde_json::to_value(r.base.bob.principal).unwrap()
    );
    // Someone opens a conversation with the bridge's account and asks for Bob in it, before the
    // bridge has joined: it joins, reads what was said, and answers there.
    let dan = "@dan:other.example";
    // The homeserver has no time for it at first, and tells of an invitation once.
    r.fake.matrix_is_busy(2);
    let asked = r
        .fake
        .matrix_opens(dan, &format!("talk {}", world::BOB_HANDLE));
    awaited("the one who asked to be told", || async {
        r.fake
            .posts()
            .iter()
            .any(|post| post.to == asked && post.text.contains("Bridged conversation"))
    })
    .await;
    let pair = bobs_pair(&r).await;
    writes(&r.bob, pair, "a question for you").await;
    awaited("Bob's question in the private room", || async {
        r.fake
            .posts()
            .iter()
            .any(|post| post.to == asked && post.text == "a question for you")
    })
    .await;
    let root = r
        .fake
        .posts()
        .into_iter()
        .find(|post| post.to == asked && post.text == "a question for you")
        .unwrap();
    r.fake
        .matrix_says(&asked, dan, &format!("talk {}", world::CAROL_HANDLE));
    awaited("a second conversation in the same room", || async {
        r.fake
            .posts()
            .iter()
            .filter(|post| post.to == asked && post.text.contains("Bridged conversation"))
            .count()
            == 2
    })
    .await;
    r.fake.matrix_says(&asked, dan, "no recipient");
    awaited("a choice before sending", || async {
        r.fake
            .posts()
            .iter()
            .any(|post| post.to == asked && post.text == CHOOSE)
    })
    .await;
    r.fake.matrix_event(
        &asked,
        dan,
        "m.room.message",
        serde_json::json!({
            "msgtype": "m.text", "body": "my answer",
            "m.relates_to": {"m.in_reply_to": {"event_id": root.id}}
        }),
    );
    awaited("the reply to reach Bob", || {
        pair_hears(&r.base.bob.endpoint, pair, "my answer")
    })
    .await;
    assert!(!pair_hears(&r.base.bob.endpoint, pair, "no recipient").await);
    // The same words in the shared room are only words.
    r.fake
        .matrix_says(room, dan, &format!("talk {}", world::BOB_HANDLE));
    r.hears(&format!("talk {}", world::BOB_HANDLE)).await;

    // A command someone types is asked of an approver, and runs once she confirms it, as hers.
    r.fake.matrix_says(room, ann, "rtk deploy web");
    let asked = r
        .proposed(&r.alice, &format!("matrix:{}/{ann}", known::HOMESERVER))
        .await;
    assert!(r.requests().await.is_empty(), "asked, and not run");
    // It runs with the rights of the one who confirms it, so she needs the right to deploy.
    r.base
        .grant(&r.base.alice, |rights| {
            rights.insert(rtk_policy::Right::new("deploy").unwrap());
        })
        .await;
    let _: Committed = completed(r.decides(&r.alice, &r.base.alice, &asked).await);
    awaited("the operation to be asked for", || async {
        r.requests().await == [(r.base.alice.principal, "deploy".to_owned())]
    })
    .await;

    r.burn(message).await;
    awaited("the message to be redacted", || async {
        r.fake.posts()[0].deleted
    })
    .await;
    r.burned_unsent().await;
    r.detach().await;

    // The end-to-end-encrypted variant is not in this build, and says so before anyone is asked.
    let sealed = r
        .alice
        .call::<ops::BridgeAttach>(&BridgeAttachRequest {
            space: r.base.space,
            principal: r.base.member.principal,
            platform: rtk_api::dto::Platform::Matrix,
            mode: Some(rtk_proto::BridgeMode::RelaySealed),
            operator: OPERATOR.into(),
            infrastructure: "Acme Cloud".into(),
            stance: Platform::Matrix.outbound_kind().default_stance(),
            approval: None,
            relay_certificate: None,
        })
        .await
        .reply;
    assert!(
        matches!(
            &sealed,
            Reply::Reported {
                outcome: Outcome::CapabilityAbsent,
                proposal_id: None,
                reason: Some(reason),
                ..
            } if reason == rtk_custodian::adapter::platform::MATRIX_REVIEW_REQUIRED
        ),
        "{sealed:?}"
    );
    r.close().await;
}

/// Bob's own daemon tells him on a platform that something happened: the closed schema and nothing
/// else, and his own name for who wrote only once he opted in to it (PRD §17.6
/// "Notify", §25 E3 notify-egress).
#[test]
fn a_notice_names_its_sender_as_the_recipient_does() {
    world::on_large_stack(|| notices(&DISCORD));
}
#[test]
fn a_telegram_notice_names_its_sender_as_the_recipient_does() {
    world::on_large_stack(|| notices(&TELEGRAM));
}
#[test]
fn a_matrix_notice_names_its_sender_as_the_recipient_does() {
    world::on_large_stack(|| notices(&MATRIX));
}
struct NoticeSetup {
    base: Box<Base>,
    bob: Daemon,
    fake: ProviderFake,
    custody: Custody,
    add: rtk_api::dto::NotifyAddRequest,
    _state: tempfile::TempDir,
}

async fn notice_setup(terms: &'static Terms) -> NoticeSetup {
    notice_on(terms, Arc::new(rtk_env::SystemClock)).await
}

async fn notice_on(terms: &'static Terms, clock: Arc<dyn rtk_env::Clock>) -> NoticeSetup {
    let base = Base::build_for(clock, terms.platform).await;
    let ca = TestCa::new();
    let fake = ProviderFake::start(&ca, terms.provider).await;
    let custody = Custody::start(&ca, &[fake.url()]).await;
    let state = rtk_testkit::private_tempdir().unwrap();
    let keys = key_store(state.path());
    let space = secret_space(&base, &base.bob, &base.b).await;
    remote_broker(&base, &base.bob, state.path());
    let credential = custody
        .credential(
            state.path(),
            &base.bob,
            space,
            &fake.credential(),
            &[Use {
                operation: "notify",
                platform: terms.platform.name(),
                account: terms.account(),
                gateway: fake.url(),
                gateway_pin: fake.spki(),
                origin: fake.url(),
                pin: fake.spki(),
            }],
        )
        .await;
    let bob = Daemon::start_in(
        &base,
        &base.bob,
        base.b.clone(),
        state.path().to_owned(),
        true,
        Some(keys),
    )
    .await;
    // The daemon publishes the space a notice's request goes through when it attaches to its broker.
    let runtime = bob.context.endpoint().unwrap();
    let (solo, _) = runtime.ensure_solo().await.unwrap();
    runtime.publish_space(solo).await.unwrap();
    let target = match terms.provider {
        // A bot writes only to someone who has opened it.
        Provider::Telegram => {
            fake.telegram_says(9001, 9001, "/start");
            "9001"
        }
        Provider::Matrix => "@bob:matrix.example",
        _ => terms.target,
    };
    let add = rtk_api::dto::NotifyAddRequest {
        platform: serde_json::from_value(terms.platform.name().into()).unwrap(),
        destinations: vec![rtk_api::dto::NotifySpace {
            space: base.space,
            space_alias: "work".into(),
        }],
        mentions: false,
        replies: false,
        sender_alias: false,
        choice: rtk_api::dto::DigestChoice::EveryMessage,
        cadence: rtk_api::dto::DigestCadence::Immediate,
        credential: Some(credential),
        target: target.into(),
    };
    NoticeSetup {
        base,
        bob,
        fake,
        custody,
        add,
        _state: state,
    }
}

#[test]
fn a_stale_authority_cannot_start_a_notification_destination() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let clock = world::OffsetClock::default();
        let NoticeSetup {
            base,
            bob,
            custody,
            add,
            _state,
            ..
        } = notice_on(&DISCORD, Arc::new(clock.clone())).await;
        world::acknowledge_pending(&base.bob, base.space).await;
        base.b.stop().await.unwrap();
        clock.advance(rtk_types::DurationMs::from_mins(31));
        let reply = bob.call::<ops::NotifyAdd>(&add).await.reply;
        assert!(
            matches!(
                reply,
                Reply::Reported {
                    outcome: Outcome::PolicyInputStale,
                    ..
                }
            ),
            "{reply:?}"
        );
        let page = rtk_api::dto::PageRequest {
            space: Some(base.space),
            ..Default::default()
        };
        assert!(
            completed(bob.call::<ops::NotifyList>(&page).await.reply)
                .items
                .is_empty()
        );
        bob.close().await;
        custody.close().await;
    });
}

struct HoldFirstUse {
    gate: rtk_bridges::transport::SocketGate,
    first: std::sync::atomic::AtomicBool,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl rtk_bridges::transport::Gate for HoldFirstUse {
    async fn call(
        &self,
        call: rtk_custodian::protocol::GateCall,
    ) -> rtk_bridges::Result<rtk_custodian::protocol::GateAnswer> {
        if matches!(call, rtk_custodian::protocol::GateCall::Use(_))
            && self.first.swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            self.entered.notify_one();
            self.release.notified().await;
        }
        self.gate.call(call).await
    }
}

#[test]
fn another_registration_posts_while_one_notice_waits_at_the_gate() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let NoticeSetup {
            base,
            bob,
            fake,
            custody,
            mut add,
            _state,
        } = notice_setup(&DISCORD).await;
        world::acknowledge_pending(&base.bob, base.space).await;
        let other = "900000000000000004";
        for target in [known::CHANNEL, other] {
            add.target = target.into();
            completed(bob.call::<ops::NotifyAdd>(&add).await.reply);
        }
        world::catch_up(&base.alice, base.space, &base.bob).await;
        world::review_destinations(&base.alice, base.space).await;
        let message = base.says(&base.alice, &base.a, "both channels").await;
        sdk::eventually(&base.bob.endpoint, || async {
            base.bob.endpoint.message_facts(message).await.is_ok()
        })
        .await;
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let worker = rtkd_core::notify_worker::NotifyWorker::start(
            bob.context.clone(),
            HoldFirstUse {
                gate: custody.gate(),
                first: true.into(),
                entered: entered.clone(),
                release: release.clone(),
            },
        );
        tokio::time::timeout(PATIENCE, entered.notified())
            .await
            .unwrap();
        // Shorter than the transport timeout: a serial worker cannot pass by timing out.
        let independent = tokio::time::timeout(
            Duration::from_secs(20),
            awaited("the unblocked notice", || async {
                !fake.posts().is_empty()
            }),
        )
        .await;
        release.notify_one();
        worker.shutdown().await;
        independent.expect("the other destination must post before release");
        let mut targets: Vec<_> = fake.posts().into_iter().map(|post| post.to).collect();
        targets.sort();
        assert_eq!(targets, [known::CHANNEL, other]);
        bob.close().await;
        custody.close().await;
    });
}

/// The daemon delivers what a local agent registered, as it does for its own endpoint (PRD §17.5,
/// §17.6), also for an agent that came while it ran.
#[test]
fn a_named_agent_is_sent_its_notices() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let NoticeSetup {
            base,
            bob,
            fake,
            custody,
            add,
            _state,
        } = notice_setup(&DISCORD).await;
        world::acknowledge_pending(&base.bob, base.space).await;
        completed(bob.call::<ops::NotifyAdd>(&add).await.reply);
        world::catch_up(&base.alice, base.space, &base.bob).await;
        let alice = Daemon::start_for(&base, &base.alice, base.a.clone()).await;
        let ask = rtk_api::dto::SpaceRequest { space: base.space };
        let offered = completed(alice.call::<ops::EgressAcknowledge>(&ask).await.reply);
        let proposal = offered.proposal.decode().unwrap();
        assert_eq!(
            proposal.id,
            base.alice
                .endpoint
                .propose_egress_acknowledgment(base.space)
                .await
                .unwrap()
        );
        world::review_destinations(&base.alice, base.space).await;
        assert!(matches!(
            alice.call::<ops::EgressAcknowledge>(&ask).await.reply,
            Reply::Reported {
                outcome: Outcome::NotFound,
                ..
            }
        ));
        let services =
            rtkd_core::agent_services::AgentServices::start(alice.context.clone(), custody.gate());
        let agents = &alice.context.agents;
        let runtime = bob.context.endpoint().unwrap();
        agents.adopt(runtime, bob.context.state_dir.clone()).await;
        base.says(&base.alice, &base.a, "for the agent").await;
        awaited("the agent's notice", || async { !fake.posts().is_empty() }).await;
        services.shutdown().await;
        assert_eq!(fake.posts().len(), 1);
        alice.close().await;
        bob.close().await;
        custody.close().await;
    });
}

async fn notices(terms: &'static Terms) {
    let _serial = SERIAL.lock().await;
    let NoticeSetup {
        base,
        bob,
        fake,
        custody,
        add: request,
        _state,
    } = notice_setup(terms).await;
    let admission = Arc::new(rtk_env::MemorySink::new());
    assert!(
        bob.context
            .endpoint()
            .unwrap()
            .endpoint()
            .trace_decisions(admission.clone())
    );
    let worker = rtkd_core::notify_worker::NotifyWorker::start(bob.context.clone(), custody.gate());
    let add = |sender_alias| rtk_api::dto::NotifyAddRequest {
        sender_alias,
        ..request.clone()
    };
    // Bob's own name for Alice. A name that would not fit the schema is refused where he types it.
    let contact = |alias: &str| rtk_api::dto::ContactRequest {
        principal: base.alice.principal,
        alias: Some(alias.into()),
    };
    let refused = bob
        .call::<ops::ContactSet>(&contact(&"x".repeat(33)))
        .await
        .reply;
    assert!(!matches!(refused, Reply::Completed { .. }), "{refused:?}");
    let _ = completed(bob.call::<ops::ContactSet>(&contact("Ally")).await.reply);
    let listed = completed(
        bob.call::<ops::ContactList>(&Default::default())
            .await
            .reply,
    );
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.items[0].alias.as_deref(), Some("Ally"));

    let tells = async |who: &sdk::Member, client: &rtk_sdk::BrokerClient, text: &str| {
        let thread = who
            .endpoint
            .space_info(base.space)
            .await
            .unwrap()
            .main_thread;
        let words = rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: text.into(),
            supersedes: None,
        });
        let sent = who
            .endpoint
            .send(rtk_sdk::Compose::new(base.space, thread, words))
            .await
            .unwrap();
        client.wait_accepted(sent, sdk::WAIT).await.unwrap();
    };
    // Carol joined after Bob, and he has not confirmed that yet: his registration would wait unsent.
    let asked = bob.call::<ops::NotifyAdd>(&add(false)).await.reply;
    assert!(
        matches!(
            asked,
            Reply::Reported {
                outcome: Outcome::CeremonyRequired,
                proposal_id: Some(_),
                ..
            }
        ),
        "{asked:?}"
    );
    world::acknowledge_pending(&base.bob, base.space).await;
    // Not opted in: a notice says that something happened, and not who did it.
    let plain = completed(bob.call::<ops::NotifyAdd>(&add(false)).await.reply);
    world::catch_up(&base.alice, base.space, &base.bob).await;
    world::review_destinations(&base.alice, base.space).await;
    tells(&base.alice, &base.a, "the words themselves").await;
    let notices = || -> Vec<serde_json::Value> {
        fake.posts()
            .iter()
            .map(|post| serde_json::from_str(&post.text).expect("the closed schema"))
            .collect()
    };
    awaited("a notice", || async { !notices().is_empty() }).await;
    awaited("the recipient's confirmed notice", || async {
        let report = completed(
            bob.call::<ops::Explain>(&rtk_api::dto::ExplainRequest {
                target: rtk_api::dto::ExplainTarget::Notify(plain.registration),
                diagram: false,
            })
            .await
            .reply,
        );
        let trace = report.registration.unwrap();
        trace.notices.len() == 1 && trace.notices == trace.deliveries
    })
    .await;
    assert!(
        admission
            .take()
            .iter()
            .any(|row| row.machine == "runtime.bridge.live"
                && row.decision == rtk_codec::to_vec(&true).unwrap())
    );
    let first = &notices()[0];
    assert_eq!(first["event"], "new-message");
    assert_eq!(first["space_alias"], "work");
    assert_eq!(first["count"], "1");
    assert!(first.get("sender_alias").is_none(), "{first}");
    let _: Committed = completed(
        bob.call::<ops::NotifyRemove>(&RegistrationRequest {
            registration: plain.registration,
        })
        .await
        .reply,
    );
    // Opted in: Bob's own name for Alice, and none for Carol, whom he has not named.
    let _ = completed(bob.call::<ops::NotifyAdd>(&add(true)).await.reply);
    for human in [&base.alice, &base.carol] {
        world::catch_up(human, base.space, &base.bob).await;
        world::review_destinations(human, base.space).await;
    }
    let before = notices().len();
    // The provider limits the first try; the notice is sent later, once.
    fake.fail_next(Fault::RateLimited);
    tells(&base.alice, &base.a, "more words").await;
    awaited("a notice that names Alice", || async {
        notices()[before..]
            .iter()
            .any(|notice| notice["sender_alias"] == "Ally")
    })
    .await;
    // Of that message alone: what was said before he registered again is not reported to him.
    assert_eq!(notices()[before..].len(), 1, "{:?}", notices());
    let named = notices().len();
    tells(&base.carol, &base.c, "and others").await;
    awaited("a notice of Carol's message", || async {
        notices().len() > named
    })
    .await;
    assert!(notices().last().unwrap().get("sender_alias").is_none());
    // An operation someone on a platform typed, that waits for Bob, is a decision pending: when the
    // bridge attached to the space says so, and not when any member writes the same.
    let alice = Daemon::start(&base).await;
    let alice_worker = BridgeWorker::start(alice.context.clone());
    let view = attach(&base, &alice, &bob, terms.platform).await;
    let attached = || async {
        let _ = base.bridge.serve_handoffs(&base.served()).await;
        rtk_bridges::principal::attachments(&base.bob.endpoint, &base.b, base.space)
            .await
            .is_ok_and(|held| !held.is_empty())
    };
    awaited("the bridge to be announced", attached).await;
    let now = base.alice.endpoint.now();
    let asks = async |who: &sdk::Member, client: &rtk_sdk::BrokerClient| {
        let decision = serde_json::json!({
            "name": "deploy",
            "args": {"text": "secret words"},
            "typed_by": {"Unlinked": {"platform": "discord", "workspace": "g", "user": "u"}},
        });
        let ask = rtk_bridges::dialogue::Dialogue::OperationProposal {
            registration: view.registration,
            proposal: rtk_proto::Proposal {
                id: ProposalId::from_bytes([8; 16]),
                class: rtk_proto::CeremonyClass::BridgeProposedOperation,
                principal: base.carol.principal,
                decision: serde_json::to_vec(&decision).unwrap(),
                created_at: now,
                expiry: now.saturating_add(rtk_types::DurationMs::from_mins(5)),
            },
            approvers: [base.bob.principal, base.carol.principal].into(),
        };
        rtk_bridges::dialogue::send(&who.endpoint, client, base.space, &ask)
            .await
            .unwrap();
    };
    let pending = || {
        notices()
            .iter()
            .filter(|notice| notice["event"] == "decision-pending")
            .count()
    };
    // The ask to approve the bridge was itself one.
    awaited("a notice of the bridge's approval", || async {
        pending() > 0
    })
    .await;
    let before = pending();
    world::acknowledge_pending(&base.alice, base.space).await;
    world::catch_up(&base.alice, base.space, &base.bob).await;
    world::review_destinations(&base.alice, base.space).await;
    asks(&base.alice, &base.a).await;
    let seen = notices().len();
    tells(&base.alice, &base.a, "after the words of no bridge").await;
    awaited("a later notice", || async { notices().len() > seen }).await;
    assert_eq!(pending(), before, "Alice is no bridge");
    asks(&base.member, &base.m).await;
    awaited("a notice of the decision", || async { pending() > before }).await;
    for post in fake.posts() {
        assert!(!post.text.contains("words"), "{}", post.text);
        assert!(post.text.len() <= 512);
    }
    worker.shutdown().await;
    alice_worker.shutdown().await;
    alice.close().await;
    bob.close().await;
    custody.close().await;
}

/// A person with nothing but the shipped programs: `rtk` against their daemon, and `rtkd device` on
/// a machine of their own.
#[cfg(target_os = "linux")]
mod person {
    use super::*;
    use second_device::SecondDevice;
    use serde_json::{Value, json};
    use std::path::PathBuf;

    pub struct Person {
        directory: tempfile::TempDir,
        /// Not yet linked until [`Self::links_a_second_device`].
        second: SecondDevice,
        rtk: PathBuf,
        rtkd: PathBuf,
    }

    /// The person's daemon holds their controller keys, as enrollment on one machine leaves them.
    fn keys(member: &sdk::Member, state: &std::path::Path) -> Arc<rtk_crypto::FileKeyStore> {
        let keys = key_store(state);
        let device = member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
        keys.put_signing_key(rtk_sdk::DEVICE_KEY, &device).unwrap();
        // The keys of `sdk::controllers`, in its order.
        let mut rng =
            rtk_crypto::SeededRng::from_seed(rtk_crypto::sha256(member.principal.as_bytes()));
        for name in ["daemon-working-controller", "daemon-recovery-controller"] {
            let key = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Controller);
            keys.put_signing_key(name, &key).unwrap();
        }
        keys
    }

    /// The rounds every daemon makes on its own, once: the person's devices state where they are,
    /// the organization's authority declares them, and the other members read it.
    async fn rounds(base: &Base, member: &sdk::Member, daemon: &Daemon) {
        let runtime = daemon.context.endpoint().unwrap();
        let client = base.client_of(member);
        let _ = rtkd_core::identity::maintain(&runtime).await;
        let authority = Some(&base.world.pki.authority);
        let _ = rtkd_core::identity::maintain_with(&member.endpoint, client, authority).await;
        for (other, client) in [
            (&base.alice, &base.a),
            (&base.bob, &base.b),
            (&base.carol, &base.c),
            (&base.member, &base.m),
        ] {
            let _ = rtkd_core::identity::maintain_with(&other.endpoint, client, None).await;
        }
    }
    /// The root of the test world's org says that everybody's controllers are elsewhere, and what a
    /// root says stands above what a daemon states. A person who enrolled on one machine has them
    /// there, with their agents.
    async fn enrolled_on_one_machine(base: &Base, member: &sdk::Member) {
        let here = rtk_types::ControllerSeparation::Cc3;
        let pki = &base.world.pki;
        let enforcement = rtk_types::EnforcementClass::X0;
        let signed = pki.posture(&member.endpoint, 2, enforcement).await;
        let mut posture = signed.statement;
        posture.declaration.controller_separation = here;
        for controller in &mut posture.controllers {
            controller.separation = here;
            controller.on_agent_host = true;
        }
        let posture = Signed::sign(posture, &pki.root).unwrap();
        // The bridge has met nobody before it joins. Whoever admits it hands this over then.
        let bridge = base.member.endpoint.identity_facts(member.principal).await;
        let bridge = bridge.is_ok().then_some(&base.member);
        for reader in [&base.alice, &base.bob, &base.carol]
            .into_iter()
            .chain(bridge)
        {
            reader
                .endpoint
                .record_posture(posture.clone())
                .await
                .unwrap();
        }
    }
    /// Until `reader` knows whether `member` has a device to decide on.
    async fn declared(
        base: &Base,
        member: &sdk::Member,
        daemon: &Daemon,
        reader: &sdk::Member,
        has: bool,
    ) {
        awaited("the authority's word on the person's devices", || async {
            rounds(base, member, daemon).await;
            reader
                .endpoint
                .has_confirming_device(member.principal)
                .await
                .unwrap()
                == has
        })
        .await;
    }

    impl Person {
        pub async fn start(
            base: &Base,
            member: &sdk::Member,
            client: &Arc<rtk_sdk::BrokerClient>,
        ) -> (Daemon, Self) {
            let directory = rtk_testkit::private_tempdir().unwrap();
            let state = directory.path().join("daemon");
            rtk_ipc::ensure_secure_socket_dir(&state).unwrap();
            remote_broker(base, member, &state);
            enrolled_on_one_machine(base, member).await;
            let keys = keys(member, &state);
            let daemon =
                Daemon::start_in(base, member, client.clone(), state, false, Some(keys)).await;
            let (rtk, rtkd) = tokio::task::spawn_blocking(|| {
                (
                    rtk_testkit::bin_path("rtk-cli", "rtk"),
                    rtk_testkit::bin_path("rtkd", "rtkd"),
                )
            })
            .await
            .unwrap();
            let person = Self {
                second: SecondDevice::new(&directory.path().join("second"), None),
                directory,
                rtk,
                rtkd,
            };
            declared(base, member, &daemon, member, false).await;
            (daemon, person)
        }

        /// The reply `rtk ARGUMENTS` prints, and the whole line as a person would carry it over.
        pub async fn rtk(&self, daemon: &Daemon, arguments: &[&str]) -> (Value, String) {
            let output = tokio::process::Command::new(&self.rtk)
                .arg("--json")
                .args(arguments)
                .env_clear()
                .env("RTK_API_SOCKET", &daemon.socket)
                .env("RTK_API_TOKEN", daemon.authorization.as_str())
                .current_dir(self.directory.path())
                .output()
                .await
                .unwrap();
            let line = String::from_utf8(output.stdout).unwrap().trim().to_owned();
            let value: Value = serde_json::from_str(&line).unwrap_or_else(|_| {
                panic!(
                    "{arguments:?}: {line} {}",
                    String::from_utf8_lossy(&output.stderr)
                )
            });
            (value["reply"].clone(), line)
        }
        pub async fn done(&self, daemon: &Daemon, arguments: &[&str]) -> (Value, String) {
            let (reply, line) = self.rtk(daemon, arguments).await;
            assert_eq!(reply["status"], "completed", "{arguments:?}: {reply}");
            (reply["result"].clone(), line)
        }
        /// `rtk ARGUMENTS` says what the person needs, and gives them no ID they could not use.
        pub async fn needs_a_device(&self, daemon: &Daemon, arguments: &[&str]) {
            let (reply, _) = self.rtk(daemon, arguments).await;
            assert_eq!(reply["outcome"], "separation-required", "{reply}");
            let reason = reply["reason"].as_str().unwrap();
            assert!(reason.contains("rtk enroll --add-device"), "{reason}");
            assert!(reason.contains("rtkd device join"), "{reason}");
            assert!(reply["proposal_id"].is_null(), "{reply}");
        }

        /// The person reads what `line` proposes on their second device and types its code. What
        /// they read, and a file with what the device printed.
        fn decides(&self, line: &str) -> (String, String) {
            let (shown, answer) = self.second.confirm(&self.rtkd, "confirm", line);
            let file = self.directory.path().join("confirmation.json");
            std::fs::write(&file, answer).unwrap();
            (
                shown["rendered"].as_str().unwrap().to_owned(),
                format!("@{}", file.display()),
            )
        }

        /// The person signs `statement` with the controller keys on their second device: what they
        /// read, and a file with the signed statement.
        fn signs(&self, statement: &rtk_proto::ControllerStatementBody) -> (String, String) {
            let line = serde_json::to_string(statement).unwrap();
            let (shown, answer) = self.second.confirm(&self.rtkd, "sign", &line);
            let file = self.directory.path().join("statement.json");
            std::fs::write(&file, answer).unwrap();
            (
                shown["rendered"].as_str().unwrap().to_owned(),
                format!("@{}", file.display()),
            )
        }
        /// `rtk send` of nothing but words, or of the whole request where `policy` states one.
        pub(super) async fn writes(&self, r: &Running, text: &str, policy: Option<Value>) {
            let space = r.base.space.to_string();
            let sent = match policy {
                None => {
                    self.rtk(&r.bob, &["send", "--space", &space, "--text", text])
                        .await
                }
                Some(policy) => {
                    let golden: Value = serde_json::from_str(include_str!(
                        "../../rtk-api/tests/golden/requests.json"
                    ))
                    .unwrap();
                    let mut request = golden["message.send"].clone();
                    request["space"] = space.into();
                    request["text"] = text.into();
                    request["idempotency_key"] = json!(rtk_types::RequestId::from_bytes([61; 16]));
                    request["derivative_policy"] = policy;
                    self.rtk(&r.bob, &["send", "--args", &request.to_string()])
                        .await
                }
            }
            .0;
            assert!(
                sent["status"] == "completed" || sent["outcome"] == "durably-queued",
                "{sent}"
            );
        }

        async fn links_a_second_device(&self, base: &Base, member: &sdk::Member, daemon: &Daemon) {
            let (invitation, _) = self.done(daemon, &["enroll", "--add-device"]).await;
            let admit = self.second.join(&self.rtkd, &invitation);
            let admit = admit.each_ref().map(String::as_str);
            let (admitted, _) = self.done(daemon, &admit).await;
            self.second.finish(&self.rtkd, &admitted);
            for reader in [member, &base.alice] {
                declared(base, member, daemon, reader, true).await;
            }
        }

        /// Alice asks for the bridge, and Bob, who has no second device yet, is told that he needs
        /// one. With it he approves what it shows, and Alice's daemon attaches the bridge.
        pub async fn approves_the_bridge(
            &self,
            base: &Base,
            alice: &Daemon,
            bob: &Daemon,
            platform: Platform,
            relay: bool,
        ) -> BridgeView {
            let mut request = attachment(base, platform);
            if relay {
                request.mode = Some(rtk_proto::BridgeMode::RelaySealed);
            }
            let ask = serde_json::to_string(&request).unwrap();
            let (asked, _) = self.rtk(alice, &["bridge", "attach", "--args", &ask]).await;
            assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
            assert!(
                asked["reason"]
                    .as_str()
                    .unwrap()
                    .contains("rtk approval list"),
                "{asked}"
            );
            let again = BridgeAttachRequest {
                approval: Some(serde_json::from_value(asked["proposal_id"].clone()).unwrap()),
                ..request
            };
            let again = serde_json::to_string(&again).unwrap();
            let (early, _) = self
                .rtk(alice, &["bridge", "attach", "--args", &again])
                .await;
            assert_eq!(early["outcome"], "ceremony-required", "{early}");

            let waiting = world::until(&base.bob.endpoint, || async {
                let (page, _) = self.done(bob, &["approval", "list"]).await;
                page["items"].as_array().unwrap().first().cloned()
            })
            .await;
            let message = json!({"message": waiting["message"]}).to_string();
            let propose = ["approval", "propose", "--args", &message];
            self.needs_a_device(bob, &propose).await;
            self.links_a_second_device(base, &base.bob, bob).await;
            // Who joined since he last wrote there comes first: what he sends waits for it (§4.3).
            let changes = base.bob.endpoint.membership_changes(base.space).await;
            if let Some(growth) = changes.unwrap().proposal {
                self.confirms(bob, growth.id).await;
            }

            let (_, line) = self.done(bob, &propose).await;
            let (shown, signed) = self.decides(&line);
            for part in [
                platform.display_name(),
                OPERATOR,
                if relay {
                    "Matrix homeservers see ciphertext"
                } else {
                    "this platform keeps what it receives"
                },
                &base.member.principal.to_string(),
                &base.alice.principal.to_string(),
                &base.space.to_string(),
            ] {
                assert!(shown.contains(part), "{part}: {shown}");
            }
            self.taken(bob, &signed).await;
            let view = world::until(&base.alice.endpoint, || async {
                let (reply, _) = self
                    .rtk(alice, &["bridge", "attach", "--args", &again])
                    .await;
                (reply["status"] == "completed").then(|| reply["result"].clone())
            })
            .await;
            serde_json::from_value(view).unwrap()
        }

        /// The bridge joined the space: it reads there which device the person decides on, and the
        /// person confirms that growth before they send there.
        pub async fn acknowledges_growth(&self, base: &Base, bob: &Daemon) {
            declared(base, &base.bob, bob, &base.member, true).await;
            let endpoint = &base.bob.endpoint;
            let proposal = world::until(endpoint, || async {
                endpoint
                    .membership_changes(base.space)
                    .await
                    .unwrap()
                    .proposal
                    .map(|proposal| proposal.id)
            })
            .await;
            self.confirms(bob, proposal).await;
        }
        /// The person confirms one of their endpoint's own decisions.
        pub async fn confirms(&self, bob: &Daemon, proposal: ProposalId) {
            let get = json!({"proposal": proposal}).to_string();
            let (_, line) = self.done(bob, &["proposal", "get", "--args", &get]).await;
            let (_, signed) = self.decides(&line);
            self.taken(bob, &signed).await;
        }
        /// `rtk confirm` takes in what the second device signed.
        async fn taken(&self, daemon: &Daemon, signed: &str) {
            let (reply, _) = self.rtk(daemon, &["confirm", "--args", signed]).await;
            assert!(
                reply["status"] == "completed" || reply["outcome"] == "durably-queued",
                "{reply}"
            );
        }

        /// The person links `user` to themselves, with the code the platform's `private`
        /// conversation showed.
        async fn links_the_account(&self, r: &Running, user: &str, private: &str) {
            let before = r.fake.posts().len();
            let link = json!({
                "registration": r.view.registration,
                "principal": r.base.bob.principal,
                "platform_account": format!("{}/{user}", known::GUILD),
            })
            .to_string();
            let link = ["bridge", "link", "--args", &link];
            let (_, line) = self.done(&r.bob, &link).await;
            let said = r.fake.posts().split_off(before);
            let said = said.iter().find(|post| post.to == private).unwrap();
            let code = said.text.split("link code is ").nth(1).unwrap();
            let code = code.split('.').next().unwrap();
            let (shown, signed) = self.decides(&line);
            for part in [
                "Discord",
                user,
                known::GUILD,
                &r.base.bob.principal.to_string(),
            ] {
                assert!(shown.contains(part), "{part}: {shown}");
            }
            let mut confirm = link.to_vec();
            confirm.extend(["--code", code, "--confirmation", &signed]);
            self.done(&r.bob, &confirm).await;
        }
    }

    /// A bridge asks a person three things, and they decide each on a device of their own, with the
    /// shipped `rtk` and `rtkd` alone (PRD §17.6, §20.1): whether it is attached, whose account
    /// somebody's is, and whether what a stranger typed is run. Without such a device each is
    /// refused with what they need.
    #[test]
    fn a_person_decides_what_a_bridge_asks_on_their_second_device() {
        world::on_large_stack(decides_on_a_second_device);
    }
    async fn decides_on_a_second_device() {
        let _serial = SERIAL.lock().await;
        // Bob approves the bridge while the space is set up.
        let r = Running::start_for(&DISCORD, true).await;
        let bob = r.person.as_ref().unwrap();
        awaited("the bridge to identify at the gateway", || async {
            r.fake.sessions().0 == 1
        })
        .await;
        r.bob_says("the bridge is open").await;
        r.shows("the bridge is open").await;

        // Carol has no second device: no code goes to an account she could not link.
        let (carols, carol) = Person::start(&r.base, &r.base.carol, &r.base.c).await;
        let before = r.fake.posts().len();
        let link = json!({
            "registration": r.view.registration,
            "principal": r.base.carol.principal,
            "platform_account": format!("{}/human-4", known::GUILD),
        })
        .to_string();
        // Nor does the bridge that Bob approved still wait for her.
        let (page, _) = carol.done(&carols, &["approval", "list"]).await;
        assert_eq!(page["items"], json!([]));
        carol
            .needs_a_device(&carols, &["bridge", "link", "--args", &link])
            .await;
        assert_eq!(r.fake.posts().len(), before);

        bob.links_the_account(&r, "human-3", "dm-human-3").await;
        r.fake.says("human-3", "this is Bob", false);
        assert_eq!(
            r.hears("this is Bob").await["trust"]["Linked"]["principal"],
            serde_json::to_value(r.base.bob.principal).unwrap()
        );

        // Somebody nobody knows types a command, which the space's approvers are asked for.
        r.base
            .grant(&r.base.bob, |rights| {
                rights.insert(rtk_policy::Right::new("deploy").unwrap());
            })
            .await;
        let options = json!([{"name": "service", "type": 3, "value": "web"}]);
        r.fake.command("human-9", "deploy", options);
        let mut asked = Vec::new();
        for (person, daemon) in [(bob, &r.bob), (&carol, &carols)] {
            let found = std::sync::Mutex::new(None);
            awaited("the approver to be asked", || async {
                let (page, _) = person.done(daemon, &["bridge", "proposals"]).await;
                let item = page["items"].as_array().unwrap().first().cloned();
                let there = item.is_some();
                *found.lock().unwrap() = item;
                there
            })
            .await;
            let item = found.into_inner().unwrap().unwrap();
            asked.push(json!({"proposal": item["id"]}).to_string());
        }
        let confirm = ["bridge", "confirm", "--args", &asked[1]];
        carol.needs_a_device(&carols, &confirm).await;
        let (told, _) = bob
            .rtk(&r.bob, &["bridge", "confirm", "--args", &asked[0]])
            .await;
        assert_eq!(told["outcome"], "ceremony-required", "{told}");
        assert!(
            told["reason"]
                .as_str()
                .unwrap()
                .contains("rtkd device confirm"),
            "{told}"
        );
        let (_, line) = bob
            .done(&r.bob, &["proposal", "get", "--args", &asked[0]])
            .await;
        let (shown, signed) = bob.decides(&line);
        for part in [
            "deploy",
            r#""web""#,
            "Discord",
            "human-9",
            known::GUILD,
            "you answer for it",
            &r.base.bob.principal.to_string(),
        ] {
            assert!(shown.contains(part), "{part}: {shown}");
        }
        assert!(r.requests().await.is_empty(), "read, and not run");
        let confirm = ["bridge", "confirm", "--args", &signed];
        bob.done(&r.bob, &confirm).await;
        let ran = [(r.base.bob.principal, "deploy".to_owned())];
        awaited("the operation to be asked for", || async {
            r.requests().await == ran
        })
        .await;
        // The same confirmation again runs nothing.
        let (again, _) = bob.rtk(&r.bob, &confirm).await;
        assert_eq!(again["outcome"], "not-found", "{again}");
        r.bob_says("deployed").await;
        r.shows("deployed").await;
        assert_eq!(r.requests().await, ran);
        carols.close().await;
        r.close().await;
    }

    /// Whether a plain `rtk send` stands on the platform follows from what its author decided for that
    /// bridge, and from nothing they would have to know of (PRD §8.8, §12.9). Opted in, it does. Opted
    /// out again, or sent with a restriction, the platform learns only that there is something.
    #[test]
    fn a_plain_message_crosses_while_its_author_opted_in() {
        world::on_large_stack(plain_messages);
    }
    async fn plain_messages() {
        let _serial = SERIAL.lock().await;
        let r = Running::start_for(&DISCORD, true).await;
        let bob = r.person.as_ref().unwrap();
        awaited("the bridge to identify at the gateway", || async {
            r.fake.sessions().0 == 1
        })
        .await;
        let target = rtk_proto::BridgeTarget::Platform {
            platform: r.base.platform.name().into(),
            operator: OPERATOR.into(),
        };
        // Each message in turn: what of it stands on the platform.
        r.bob_says("the bridge is open").await;
        r.shows("the bridge is open").await;
        let mut posts = r.fake.posts().len();
        let mut stands = async |text: &str, policy: Option<Value>| {
            bob.writes(&r, text, policy).await;
            posts += 1;
            awaited("the bridge to post", || async {
                r.fake.posts().len() >= posts
            })
            .await;
            let posted = r.fake.posts().last().unwrap().text.clone();
            assert_eq!(r.fake.posts().len(), posts, "one post for {text:?}");
            let withheld = posted.starts_with(rtk_bridges::outbound::WITHHELD_PLACEHOLDER);
            assert_eq!(posted.contains(text), !withheld, "{posted}");
            !withheld
        };
        // Bob opted in before the bridge came.
        assert!(stands("opted in", None).await);
        // His own word on one message is stricter than his default.
        let restricted = json!({
            "quote": "within-space", "cross_post": "within-space", "snapshot": "within-space",
            "webhook": "within-space", "project": "within-space", "bridge_platforms": [],
        });
        assert!(!stands("for the space alone", Some(restricted)).await);

        let (consent, _) = bob.done(&r.bob, &["consent", "list"]).await;
        let withdraw = json!({
            "base_version": consent["version"],
            "changes": [{"kind": "withdraw-bridge", "target": target, "scope": "global"}],
        })
        .to_string();
        let (withdrawn, _) = bob
            .rtk(&r.bob, &["consent", "withdraw", "--args", &withdraw])
            .await;
        assert_eq!(withdrawn["outcome"], "durably-queued", "{withdrawn}");
        assert!(!stands("opted out again", None).await);
        // It stays so once his daemon has published what his manifest says anew.
        tokio::time::sleep(ROUND).await;
        assert!(!stands("still opted out", None).await);

        // The first message after a new opt-in crosses, however soon it is written.
        let (shown, signed) = bob.signs(&rtk_proto::ControllerStatementBody::BridgeOptIn {
            target,
            space: None,
            expiry: r
                .base
                .bob
                .endpoint
                .now()
                .saturating_add(rtk_types::DurationMs::from_days(7)),
        });
        assert!(shown.contains(OPERATOR), "{shown}");
        let (opted, _) = bob
            .rtk(&r.bob, &["consent", "bridge-opt-in", "--args", &signed])
            .await;
        assert_eq!(opted["outcome"], "durably-queued", "{opted}");
        assert!(stands("opted in once more", None).await);
        r.close().await;
    }
}

#[test]
fn twilio_hosts_only_the_untimed_sibling_of_a_timed_picture() {
    world::on_large_stack(timed_picture);
}

async fn timed_picture() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let r = Running::start_on(Arc::new(clock.clone()), &TWILIO, false).await;
    r.bob_says("ready").await;
    r.shows("ready").await;
    let info = r.base.bob.endpoint.space_info(r.base.space).await.unwrap();
    let main = info.main_thread;
    let mut compose = r
        .bob_composes(
            main,
            "two pictures",
            &[
                ("short.png", "image/png", b"temporary"),
                ("long.png", "image/png", b"lasting"),
            ],
        )
        .await;
    let bob = &r.base.bob.endpoint;
    let until = bob
        .now()
        .saturating_add(rtk_types::DurationMs::from_mins(2));
    let file = compose.attachments.remove(0).expire_at(until).unwrap();
    compose.attachments.insert(0, file);
    let sent = bob.send(compose).await.unwrap();
    r.base.b.wait_accepted(sent, sdk::WAIT).await.unwrap();
    let message = bob.sent_ref(sent).await.unwrap();
    r.shows("two pictures").await;
    let post = r.fake.posts().last().unwrap().clone();
    assert_eq!(post.files, 1);
    assert!(post.text.contains("open it in a native client"));
    awaited("the untimed picture", || async {
        !r.fake.fetched().is_empty()
    })
    .await;
    let got = r.fake.fetched()[0].clone();
    assert_eq!(got.bytes, b"lasting");
    assert_eq!(r.kept_files(), 1);
    r.base
        .pass_time(&clock, rtk_types::DurationMs::from_mins(3))
        .await;
    assert!(bob.bridge_message(message).await.is_ok());
    assert_eq!(r.fake.fetch(&got.url).await.bytes, b"lasting");
    assert_eq!(r.kept_files(), 1);
    r.close().await;
}

/// The isolated test build supplies an independent review fixture. The ordinary
/// build exercises the refusal in the unencrypted Matrix journey above.
#[test]
#[ignore = "requires the isolated matrix-relay-test build"]
fn encrypted_matrix_two_devices() {
    assert!(rtk_custodian::adapter::platform::matrix_reviewed());
    world::on_large_stack(encrypted_matrix);
}

async fn encrypted_matrix() {
    use matrix_sdk_crypto::{
        AttachmentDecryptor, AttachmentEncryptor, DecryptionSettings, EncryptionSettings,
        EncryptionSyncChanges, OlmMachine, TrustRequirement, types::requests::AnyOutgoingRequest,
    };
    use ruma::{
        api::client::{
            keys::{get_keys, upload_keys},
            to_device::send_event_to_device,
        },
        device_id, room_id, user_id,
    };
    use serde_json::{Value, from_value, json};
    use std::io::Read;
    let _serial = SERIAL.lock().await;
    let room = room_id!("!ops:matrix.example");
    let peer = user_id!("@peer:matrix.example");
    let bot = user_id!("@bridge:matrix.example");
    let client = OlmMachine::new(peer, device_id!("PEER")).await;
    async fn publish(client: &OlmMachine) -> Value {
        let mut keys = Value::Null;
        for outgoing in client.outgoing_requests().await.unwrap() {
            if let AnyOutgoingRequest::KeysUpload(k) = outgoing.request() {
                keys = json!({"device_keys":k.device_keys,"one_time_keys":k.one_time_keys});
                let response = upload_keys::v3::Response::new(
                    from_value(json!({"signed_curve25519":50})).unwrap(),
                );
                client
                    .mark_request_as_sent(outgoing.request_id(), &response)
                    .await
                    .unwrap();
            }
        }
        keys
    }
    let keys = publish(&client).await;
    let leaving = OlmMachine::new(user_id!("@leaving:matrix.example"), device_id!("PEER")).await;
    let mut r = Running::start_with_keys(
        Arc::new(rtk_env::SystemClock),
        &MATRIX,
        cfg!(target_os = "linux"),
        Some(json!([keys, publish(&leaving).await])),
        CustodianClass::Sc2,
    )
    .await;
    awaited("the bridge to publish its public device keys", || async {
        !r.fake.matrix_bridge_keys().is_null()
    })
    .await;
    let (qid, _) = client.query_keys_for_users([bot]);
    let mut response = get_keys::v3::Response::new();
    response.device_keys = from_value(
        json!({(known::MATRIX_BOT):{"RELAY":r.fake.matrix_bridge_keys()["device_keys"]}}),
    )
    .unwrap();
    client.mark_request_as_sent(&qid, &response).await.unwrap();
    let message = r
        .bob_sends(
            "sealed plans",
            &[("private.txt", "text/plain", b"initial draft")],
        )
        .await;
    awaited("two encrypted parts", || async {
        r.fake.matrix_ciphertexts().len() == 2
    })
    .await;
    let settings = DecryptionSettings {
        sender_device_trust_requirement: TrustRequirement::Untrusted,
    };
    let sync = EncryptionSyncChanges {
        to_device_events: from_value(json!(r.fake.matrix_inbox())).unwrap(),
        changed_devices: &Default::default(),
        one_time_keys_counts: &Default::default(),
        unused_fallback_keys: None,
        next_batch_token: None,
    };
    client.receive_sync_changes(sync, &settings).await.unwrap();
    let events = r.fake.matrix_ciphertexts();
    let mut received = Vec::new();
    for event in &events {
        let clear = client
            .decrypt_room_event(&from_value(event.clone()).unwrap(), room, &settings)
            .await
            .unwrap();
        let value: Value = serde_json::from_str(clear.event.json().get()).unwrap();
        received.push(value["content"].clone());
    }
    assert_eq!(received[0]["body"], "sealed plans");
    assert_eq!(received[1]["filename"], "private.txt");
    let metadata = &received[1]["file"];
    let media = r.fake.matrix_cipherfile(metadata["url"].as_str().unwrap());
    assert_ne!(media, b"initial draft");
    let mut bytes = Vec::new();
    AttachmentDecryptor::new(&mut media.as_slice(), from_value(metadata.clone()).unwrap())
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes, b"initial draft");

    // Hold the room key while sending the first event. It can only be read
    // after another polling round, without redelivery by the sender.
    let shares = client
        .share_room_key(room, std::iter::once(bot), EncryptionSettings::default())
        .await
        .unwrap();
    assert!(!shares.is_empty());
    let mut delayed = Vec::new();
    for req in shares {
        delayed.push(json!({"sender":peer,"type":req.event_type,"content":json!(req.messages)[known::MATRIX_BOT]["RELAY"]}));
        client
            .mark_request_as_sent(&req.txn_id, &send_event_to_device::v3::Response::new())
            .await
            .unwrap();
    }
    let send = async |body: Value| {
        let encrypted = client
            .encrypt_room_event_raw(room, "m.room.message", &from_value(body).unwrap())
            .await
            .unwrap();
        r.fake.matrix_event(
            room.as_str(),
            peer.as_str(),
            "m.room.encrypted",
            json!(encrypted.content),
        )
    };
    let original = send(json!({"msgtype":"m.text","body":"late message"})).await;
    tokio::time::sleep(ROUND).await;
    assert!(r.heard_texts().await.is_empty());
    // Drop the bridge worker after the ciphertext arrives. Its next round
    // must reopen the cursor and consult the same custodian device.
    r.service.shutdown().await;
    r.service = BridgeServiceWorker::start(
        r.bridge_daemon.context.clone(),
        r.custody.gate(),
        r.role.clone(),
    )
    .unwrap();
    for event in delayed {
        r.fake.matrix_to_bridge(event);
    }
    r.fake.matrix_event(
        room.as_str(),
        peer.as_str(),
        "m.room.encrypted",
        json!({"algorithm":"unknown"}),
    );
    let twice = client
        .encrypt_room_event_raw(
            room,
            "m.room.message",
            &from_value(json!({"msgtype":"m.text","body":"only once"})).unwrap(),
        )
        .await
        .unwrap();
    for _ in 0..2 {
        r.fake.matrix_event(
            room.as_str(),
            peer.as_str(),
            "m.room.encrypted",
            json!(twice.content),
        );
    }
    send(json!({"msgtype":"m.text","body":"next message"})).await;
    awaited(
        "late key and a message after an undecryptable event",
        || async {
            let texts = r.heard_texts().await;
            texts.iter().any(|s| s.ends_with("late message"))
                && texts.iter().any(|s| s.ends_with("next message"))
        },
    )
    .await;
    r.hears("[Matrix pinned device] next message").await;
    assert_eq!(
        r.heard_texts()
            .await
            .iter()
            .filter(|s| s.ends_with("only once"))
            .count(),
        1
    );
    for heard in r.heard().await {
        assert_eq!(heard["trust"], "BridgeAsserted");
    }
    send(json!({"msgtype":"m.text","body":"* corrected","m.new_content":{"msgtype":"m.text","body":"corrected"},"m.relates_to":{"rel_type":"m.replace","event_id":original}})).await;
    awaited("an edit naming the original", || async {
        r.heard_texts()
            .await
            .iter()
            .any(|s| s.contains(&original) && s.ends_with("corrected"))
    })
    .await;

    let mut input = &b"private answer"[..];
    let mut encryptor = AttachmentEncryptor::new(&mut input);
    let mut ciphertext = vec![];
    encryptor.read_to_end(&mut ciphertext).unwrap();
    let mut file = json!(encryptor.finish());
    file["url"] = json!(r.fake.matrix_upload_cipherfile(ciphertext));
    send(json!({"msgtype":"m.file","body":"my answer","filename":"answer.txt","file":file,"info":{"mimetype":"text/plain"}})).await;
    awaited("the encrypted reply file", || async {
        r.heard_texts()
            .await
            .iter()
            .any(|s| s.ends_with("my answer"))
    })
    .await;
    let caption = r
        .heard_texts()
        .await
        .into_iter()
        .find(|s| s.ends_with("my answer"))
        .unwrap();
    assert_eq!(r.file_with(&caption, 14).await, b"private answer");
    r.fake.matrix_event(
        room.as_str(),
        peer.as_str(),
        "m.room.redaction",
        json!({"redacts":original}),
    );
    r.hears(&format!("[Matrix redaction of {original}]")).await;
    assert!(
        r.fake
            .matrix_shares()
            .contains(&"@leaving:matrix.example".to_owned())
    );
    // With a second person in the room the code would not reach the account alone, so nothing is said.
    let asked = r
        .bob
        .call::<ops::BridgeLink>(&BridgeLinkRequest {
            principal: r.base.bob.principal,
            registration: r.view.registration,
            platform_account: format!("{}/{peer}", known::HOMESERVER),
            proposal: None,
            code: None,
            confirmation: None,
        })
        .await;
    assert!(
        matches!(asked.reply, Reply::Reported { .. }),
        "{:?}",
        asked.reply
    );
    assert_eq!(r.fake.matrix_ciphertexts().len(), 2);
    assert!(r.fake.matrix_shares().is_empty());
    r.fake.matrix_peer(json!([keys]));
    #[cfg(target_os = "linux")]
    r.person
        .as_ref()
        .unwrap()
        .writes(&r, "new membership", None)
        .await;
    #[cfg(not(target_os = "linux"))]
    r.bob_says("new membership").await;
    awaited("another session", || async {
        r.fake.matrix_ciphertexts().len() == 3
    })
    .await;
    assert_ne!(
        events[0]["content"]["session_id"],
        r.fake.matrix_ciphertexts()[2]["content"]["session_id"]
    );
    assert_eq!(r.fake.matrix_shares(), [peer.as_str()]);
    // Bob says that this account is his. The code goes, encrypted, to its pinned device alone, and the
    // ceremony names that device's key.
    let (request, held) = r.begins_link(format!("{}/{peer}", known::HOMESERVER)).await;
    let pin = keys["device_keys"]["keys"]["ed25519:PEER"]
        .as_str()
        .unwrap();
    assert!(
        rtk_bridges::identity::render(&held)
            .unwrap()
            .contains(&format!("{pin:?}"))
    );
    let said = r.fake.matrix_ciphertexts();
    assert_eq!(said.len(), 4);
    assert_eq!(r.fake.matrix_shares(), [peer.as_str()]);
    let sync = EncryptionSyncChanges {
        to_device_events: from_value(json!(r.fake.matrix_inbox())).unwrap(),
        changed_devices: &Default::default(),
        one_time_keys_counts: &Default::default(),
        unused_fallback_keys: None,
        next_batch_token: None,
    };
    client.receive_sync_changes(sync, &settings).await.unwrap();
    let clear = client
        .decrypt_room_event(&from_value(said[3].clone()).unwrap(), room, &settings)
        .await
        .unwrap();
    let clear: Value = serde_json::from_str(clear.event.json().get()).unwrap();
    let code = clear["content"]["body"]
        .as_str()
        .and_then(|text| text.split("link code is ").nth(1))
        .and_then(|rest| rest.split('.').next())
        .expect("the code is in the encrypted room")
        .to_owned();
    r.confirms_link(request, held, code).await;
    r.fake.matrix_query_unavailable(true);
    send(json!({"msgtype":"m.text","body":"this is Bob"})).await;
    tokio::time::sleep(ROUND).await;
    assert!(
        !r.heard_texts()
            .await
            .iter()
            .any(|s| s.ends_with("this is Bob"))
    );
    r.fake.matrix_query_unavailable(false);
    let heard = r.hears("[Matrix pinned device] this is Bob").await;
    assert_eq!(
        heard["trust"]["Linked"]["principal"],
        serde_json::to_value(r.base.bob.principal).unwrap()
    );
    r.fake.matrix_peer(json!([]));
    send(json!({"msgtype":"m.text","body":"missing device listing"})).await;
    // The account is Bob's still, but nothing shows that his device said this.
    let heard = r
        .hears("[Matrix unverified device] missing device listing")
        .await;
    assert_eq!(heard["trust"], "BridgeAsserted");
    let replaced = OlmMachine::new(peer, device_id!("PEER")).await;
    r.fake.matrix_peer(json!([publish(&replaced).await]));
    send(json!({"msgtype":"m.text","body":"changed listing"})).await;
    r.hears("[Matrix changed device key] changed listing").await;
    r.bob_says("no delivery on a changed key").await;
    let hold = async || {
        completed(
            r.bob
                .call::<ops::BridgeList>(&Default::default())
                .await
                .reply,
        )
        .items
        .into_iter()
        .find(|v| v.registration == r.view.registration)
        .unwrap()
        .held
    };
    awaited("reason for the Matrix hold", || async {
        hold()
            .await
            .is_some_and(|why| why.contains("verify device fingerprints"))
    })
    .await;
    tokio::time::sleep(ROUND).await;
    assert_eq!(r.fake.matrix_ciphertexts().len(), 4);
    assert!(r.fake.matrix_shares().is_empty());
    r.fake.matrix_peer(json!([keys]));
    awaited("held post resumed", || async {
        r.fake.matrix_ciphertexts().len() == 5 && hold().await.is_none()
    })
    .await;
    r.burn(message).await;
    awaited("both original encrypted parts redacted", || async {
        r.fake.posts().iter().take(2).all(|p| p.deleted)
    })
    .await;
    assert!(r.custody.matrix_records() > 0);
    r.detach().await;
    awaited("device state erased after detach", || async {
        r.custody.matrix_records() == 0
    })
    .await;

    r.close().await;
}
