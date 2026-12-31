//! Links and pastes through the shipped binaries (PRD §13.4, §13.5, §13.10): `rtk` talks to
//! `rtkd`, whose embedded broker serves the box, and a holder opens it with only the URL.
#![cfg(unix)]
#[cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[cfg(target_os = "linux")]
#[allow(dead_code)] // The fixture of the secret suite; one test here needs part of it.
#[path = "support/secret.rs"]
mod secret;
mod support;

use rtk_api::{dto::*, ops};
use rtk_links::{linkbox, urls::OpenUrl};
use rtk_net::{Destination, InternalDestination, Network, NetworkPolicy, Protocol};
use rtk_testkit::agents::{AgentResponse, NaiveAgent, Reach};
use rtk_types::{HasOutcome, Outcome};
use std::sync::Arc;
use support::{Daemon, completed};

/// Build every executable these tests run before any daemon starts: a daemon re-execs itself,
/// and a build of `rtkd` for one feature set replaces the file another test's daemon runs.
async fn build_binaries() {
    support::binary("rtk-cli", "rtk").await;
    // The secret fixture's daemon.
    #[cfg(target_os = "linux")]
    tokio::task::spawn_blocking(|| {
        rtk_testkit::bin_path_with_features("rtkd", "rtkd", &["postgres"])
    })
    .await
    .unwrap();
    support::binary("rtkd", "rtkd").await;
}

async fn bootstrap() -> (Daemon, UpResult) {
    build_binaries().await;
    let daemon = Daemon::start().await;
    let (status, reply) = daemon.cli(&["up"], None).await;
    assert!(
        status.success(),
        "rtk up: {status}, {}",
        reply["reply"]["outcome"]
    );
    (daemon, completed(serde_json::from_value(reply).unwrap()))
}

/// A holder's network: only the broker's own pinned certificate is trusted.
fn holder(state: &std::path::Path, origin: &str) -> Network {
    holder_trusting(std::fs::read(state.join("broker/tls.der")).unwrap(), origin)
}

fn holder_trusting(ca: Vec<u8>, origin: &str) -> Network {
    let destination = Destination::parse(origin).unwrap();
    let mut policy = NetworkPolicy::default();
    policy.allowed_origins.insert(destination.origin().clone());
    policy
        .allowed_ports
        .insert((Protocol::Https, destination.port()));
    policy.internal_destinations.push(InternalDestination {
        origin: destination.origin().clone(),
        addresses: [std::net::Ipv4Addr::LOCALHOST.into()].into(),
    });
    let tls = rtk_net::tls::ClientTls::new(
        rtk_net::tls::TrustRoots::Private(vec![ca.into()]),
        None,
        None,
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    Network::new(policy, Arc::new(rtk_net::SystemDns::new().unwrap()), tls)
}

// Supply public trust anchors before the journey. Neither agent can call the daemon.
fn reader(daemon: &Daemon, reach: Reach) -> NaiveAgent {
    let root = std::fs::read(daemon.state.path().join("broker/tls.der")).unwrap();
    NaiveAgent::trusting(reach, root.into())
}

async fn creator(daemon: &Daemon, up: &UpResult) -> rtk_identity::DeviceCertificate {
    let devices = completed(
        daemon
            .call::<ops::DeviceList>(&PrincipalPageRequest {
                principal: up.principal,
                cursor: None,
                limit: 64,
            })
            .await,
    );
    devices
        .items
        .into_iter()
        .map(|view| view.certificate.decode().unwrap().statement)
        .find(|certificate| certificate.device == up.device)
        .unwrap()
}

fn upgrade(page: &AgentResponse) -> Option<&str> {
    if page.status != 200 || page.truncated || page.cached {
        return None;
    }
    std::str::from_utf8(&page.body)
        .ok()?
        .lines()
        .find(|line| line.contains("reach R1"))
}

/// §17.4 R0 has only a page reader. A stale admission key is no invitation.
async fn read_handle(daemon: &Daemon, request: &LinkCreateRequest) {
    let template = rtk_policy::SpaceTemplate::Community;
    let mut policy = rtk_policy::TemplateDocument::builtin(template).policy;
    policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
    policy.discoverability = rtk_types::Discoverability::Unlisted;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    let args = serde_json::json!({
        "name": "readers", "template": template.id(), "confidentiality": policy.confidentiality,
        "discoverability": policy.discoverability, "required_capabilities": [],
        "retention": null, "policy": policy, "witnesses": null, "kt_max_staleness": null,
    })
    .to_string();
    let (status, space) = daemon
        .cli(&["space", "create", "--args", &args], None)
        .await;
    assert!(status.success(), "{space}");
    let mut input = request.clone();
    input.space = serde_json::from_value(space["reply"]["result"]["space"].clone()).unwrap();
    input.level = rtk_types::LinkLevel::L0;
    input.verb = rtk_policy::LinkVerb::View;
    input.uses = None;
    let args = serde_json::to_string(&input).unwrap();
    let (status, created) = daemon.cli(&["link", "create", "--args", &args], None).await;
    assert!(status.success(), "{created}");
    let result = &created["reply"]["result"];
    let visibility = completed(
        daemon
            .call::<ops::SecurityAnswer>(&SecurityQuestion::Visibility {
                space: Some(input.space),
            })
            .await,
    );
    assert!(visibility.text().contains(result["link"].as_str().unwrap()));
    assert!(visibility.text().contains(" issued "));
    assert!(visibility.text().contains("onward copies are unknown"));
    let url = result["public_url"].as_str().unwrap();
    let mut agent = reader(daemon, Reach::R0);
    agent.truncate_next(32);
    let cut = agent.fetch(url).await.unwrap();
    assert!(cut.truncated && upgrade(&cut).is_none());
    let page = agent.fetch(url).await.unwrap();
    let instructions = upgrade(&page).unwrap();
    assert!(instructions.contains("no content or authority"));
    assert!(instructions.contains("header-capable HTTP tool"));
    assert!(
        std::str::from_utf8(&page.body)
            .unwrap()
            .contains("Admission HPKE key")
    );
    agent.cache_get(url, page).unwrap();
    let args = serde_json::json!({"link": result["link"]}).to_string();
    assert!(
        daemon
            .cli(&["link", "revoke", "--args", &args], None)
            .await
            .0
            .success()
    );
    let stale = agent.fetch(url).await.unwrap();
    assert!(stale.cached && upgrade(&stale).is_none());
    let mut fresh = reader(daemon, Reach::R0);
    assert_eq!(fresh.fetch(url).await.unwrap().status, 404);
    fresh.refuse_origin(&url::Url::parse(url).unwrap().origin().ascii_serialization());
    assert_eq!(
        fresh.fetch(url).await.err().unwrap().outcome(),
        Outcome::TargetUnavailable
    );
}

/// §17.4 R2 uses bare HTTPS and the public local box format. Check provenance
/// against the expected creator, never against a device selected by the box.
async fn open(
    agent: &mut NaiveAgent,
    certificate: &rtk_identity::DeviceCertificate,
    url: &str,
    redeem: bool,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, Outcome> {
    let open = OpenUrl::parse(url).map_err(|e| e.outcome())?;
    open.verify_final_origin().map_err(|e| e.outcome())?;
    let method = if redeem {
        http::Method::POST
    } else {
        http::Method::GET
    };
    let response = agent
        .request(
            method,
            open.destination().url(),
            http::HeaderMap::new(),
            &[],
        )
        .await
        .map_err(|e| e.outcome())?;
    if response.status == 404 {
        return Err(Outcome::NotFound);
    }
    assert_eq!(response.status, 200);
    verify_box(&response.body, &open, certificate, passphrase)
}

fn verify_box(
    bytes: &[u8],
    open: &OpenUrl,
    certificate: &rtk_identity::DeviceCertificate,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, Outcome> {
    let passphrase = passphrase.map(|text| rtk_crypto::Passphrase::new(text.to_owned()));
    let unverified = linkbox::decrypt(bytes, &open.fragment, passphrase.as_ref())
        .map_err(|error| error.outcome())?;
    let link = rtk_links::urls::PublicLinkUrl::parse(open.destination().url())
        .unwrap()
        .id();
    let opened = unverified
        .verify(certificate, link)
        .map_err(|error| error.outcome())?;
    Ok(opened.content.to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_requests_leave_pastes_for_the_holder() {
    check_paste(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_requests_reject_snapshot_shaped_files() {
    check_paste(false).await;
}

async fn check_paste(once: bool) {
    let (daemon, up) = bootstrap().await;
    let certificate = creator(&daemon, &up).await;
    let mut agent = reader(&daemon, Reach::R2);
    let encoded = rtk_links::snapshot::Snapshot::default().encode().unwrap();
    let args = if once {
        vec!["paste", "--once"]
    } else {
        vec!["paste"]
    };
    let files = [b"file\x00\xff".as_slice(), encoded.as_slice()];
    for content in files {
        let (status, pasted) = daemon.cli(&args, Some(content)).await;
        assert!(status.success(), "{}", pasted["reply"]["outcome"]);
        let result = &pasted["reply"]["result"];
        let url = result["share_url"].as_str().unwrap();
        let request = LinkOpenRequest {
            link: serde_json::from_value(result["link"].clone()).unwrap(),
            credential_transfer: None,
            passphrase_transfer: None,
            capability_ref: None,
        };
        let response = if once {
            daemon.call::<ops::LinkRedeem>(&request).await
        } else {
            daemon.call::<ops::LinkOpen>(&request).await
        };
        assert_eq!(response.reply.outcome(), Some(&Outcome::TargetMismatch));
        assert_eq!(
            open(&mut agent, &certificate, url, once, None)
                .await
                .unwrap(),
            content
        );
        if once {
            assert_eq!(
                open(&mut agent, &certificate, url, true, None).await,
                Err(Outcome::NotFound)
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rtk_paste_prints_a_url_that_opens_once_and_a_passphrase_makes_it_l2() {
    let (daemon, up) = bootstrap().await;
    let certificate = creator(&daemon, &up).await;
    let mut agent = reader(&daemon, Reach::R2);

    // `rtk paste --once < file`: the URL carries the key only in its fragment.
    let content = b"burn after reading \xff\x00 bytes";
    let (status, pasted) = daemon
        .cli(&["paste", "--once", "--expire", "1h"], Some(content))
        .await;
    assert!(status.success(), "{pasted}");
    let url = pasted["reply"]["result"]["share_url"].as_str().unwrap();
    assert!(url.contains('#'), "the key travels in the fragment");
    assert_eq!(pasted["reply"]["result"]["mode"], "once");
    assert_eq!(pasted["reply"]["result"]["level"], "L1");
    assert!(
        pasted["reply"]["result"]
            .get("credential_transfer")
            .is_none(),
        "the private handoff is consumed by the client"
    );
    assert!(
        pasted["reply"]["result"]["public_url"]
            .as_str()
            .unwrap()
            .find('#')
            .is_none()
    );
    // A fragment-stripping fetcher gets the same instructions as a bare URL.
    let mut bare = reader(&daemon, Reach::R0);
    let stripped = bare.fetch(url).await.unwrap();
    let public = pasted["reply"]["result"]["public_url"].as_str().unwrap();
    assert_eq!(stripped.body, bare.fetch(public).await.unwrap().body);
    assert!(upgrade(&stripped).is_some());
    assert_eq!(
        open(&mut agent, &certificate, public, true, None).await,
        Err(Outcome::Malformed)
    );
    // A GET shows instructions and consumes nothing; the one POST returns the pasted bytes.
    assert!(
        open(&mut agent, &certificate, url, false, None)
            .await
            .is_err()
    );
    assert_eq!(
        open(&mut agent, &certificate, url, true, None)
            .await
            .unwrap(),
        content
    );
    assert_eq!(
        open(&mut agent, &certificate, url, true, None)
            .await
            .unwrap_err(),
        Outcome::NotFound,
        "the box is deleted after the first confirmed redemption"
    );

    let (status, repeat) = daemon.cli(&["paste"], Some(content)).await;
    assert!(status.success());
    let url = repeat["reply"]["result"]["share_url"].as_str().unwrap();
    assert_eq!(repeat["reply"]["result"]["level"], "L1");
    // A 32-byte prefix cannot fill the age reader’s initial 36-byte probe.
    // Reader failures share the invalid-box outcome.
    agent.truncate_next(32);
    assert_eq!(
        open(&mut agent, &certificate, url, false, None).await,
        Err(Outcome::NotVisible)
    );
    for _ in 0..2 {
        assert_eq!(
            open(&mut agent, &certificate, url, false, None)
                .await
                .unwrap(),
            content
        );
    }

    // A valid age envelope alone cannot vouch for the contents.
    let parsed = OpenUrl::parse(url).unwrap();
    let fetched = agent.fetch(parsed.destination().url()).await.unwrap();
    let guide = fetched.headers["ratatoskr-link"].to_str().unwrap();
    assert!(guide.contains("L1 view repeatable") && guide.contains("age"));
    let identity: age::x25519::Identity = parsed.fragment.identity_text().parse().unwrap();
    let mut altered = zeroize::Zeroizing::new(age::decrypt(&identity, &fetched.body).unwrap());
    *altered.last_mut().unwrap() ^= 1;
    let boxed = age::encrypt(&identity.to_public(), &altered).unwrap();
    assert_eq!(
        verify_box(&boxed, &parsed, &certificate, None),
        Err(Outcome::NotVisible)
    );

    // `--passphrase` makes it L2: a generated passphrase is shown beside the URL, never in it.
    let (status, secured) = daemon
        .cli(&["paste", "--passphrase"], Some(b"second paste"))
        .await;
    assert!(status.success(), "{secured}");
    assert_eq!(secured["reply"]["result"]["level"], "L2");
    let url = secured["reply"]["result"]["share_url"].as_str().unwrap();
    let passphrase = secured["reply"]["result"]["passphrase"].as_str().unwrap();
    assert!(!url.contains(passphrase));
    assert_eq!(
        open(&mut agent, &certificate, url, false, None).await,
        Err(Outcome::PolicyDenied)
    );
    assert_eq!(
        open(&mut agent, &certificate, url, false, Some(passphrase))
            .await
            .unwrap(),
        b"second paste"
    );
    // PRD §3.9: a deployment can ask for a stronger one. Each symbol of it holds five bits.
    let bits = |passphrase: &str| passphrase.chars().filter(|c| *c != '-').count() * 5;
    assert!((96..101).contains(&bits(passphrase)));
    let (_, current) = daemon.cli(&["config", "get"], None).await;
    let current = current["reply"]["result"]["toml"].as_str().unwrap();
    let mut settings: toml::Table = current.parse().unwrap();
    settings.insert(
        "bounds".into(),
        toml::toml! { passphrase-entropy = "160bits" }.into(),
    );
    let arguments = serde_json::json!({ "toml": settings.to_string() }).to_string();
    let (status, set) = daemon
        .cli(&["config", "set", "--args", &arguments], None)
        .await;
    assert!(status.success(), "{set}");
    let (status, stronger) = daemon
        .cli(&["paste", "--passphrase"], Some(b"third paste"))
        .await;
    assert!(status.success(), "{stronger}");
    let url = stronger["reply"]["result"]["share_url"].as_str().unwrap();
    let longer = stronger["reply"]["result"]["passphrase"].as_str().unwrap();
    assert_eq!(bits(longer), 160);
    assert_eq!(
        open(&mut agent, &certificate, url, false, Some(longer))
            .await
            .unwrap(),
        b"third paste"
    );
    let url = secured["reply"]["result"]["share_url"].as_str().unwrap();
    // At the local file boundary keep the real inner box and salt. Even without
    // a passphrase the reader must distinguish excessive work from a missing factor.
    let parsed = OpenUrl::parse(url).unwrap();
    let fetched = agent.fetch(parsed.destination().url()).await.unwrap();
    let guide = fetched.headers["ratatoskr-link"].to_str().unwrap();
    assert!(guide.contains("L2 view repeatable") && guide.contains("passphrase"));
    let identity: age::x25519::Identity = parsed.fragment.identity_text().parse().unwrap();
    let middle = age::decrypt(&identity, &fetched.body).unwrap();
    let salt = middle.windows(3).position(|w| w == b" s=").unwrap();
    let mut costly = b"rtk-linkbox-pw/1 argon2id m=1048577 t=3 p=1".to_vec();
    costly.extend_from_slice(&middle[salt..]);
    let boxed = age::encrypt(&identity.to_public(), &costly).unwrap();
    assert_eq!(
        verify_box(&boxed, &parsed, &certificate, None),
        Err(Outcome::Failed)
    );
    // The creator lists, reads and revokes it; after revocation the holder gets not-found.
    let (status, listed) = daemon
        .cli(
            &[
                "link",
                "list",
                "--args",
                r#"{"space":null,"cursor":null,"limit":10}"#,
            ],
            None,
        )
        .await;
    assert!(status.success(), "{listed}");
    let items = listed["reply"]["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let link = secured["reply"]["result"]["link"].as_str().unwrap();
    let args = format!(r#"{{"link":"{link}"}}"#);
    let (status, _) = daemon.cli(&["link", "revoke", "--args", &args], None).await;
    assert!(status.success());
    assert_eq!(
        open(&mut agent, &certificate, url, false, Some(passphrase))
            .await
            .unwrap_err(),
        Outcome::NotFound
    );
    // An empty paste is refused before anything is staged.
    let (status, empty) = daemon.cli(&["paste"], Some(b"")).await;
    assert!(!status.success(), "{empty}");
}

/// A stranger with the URL and `age`: fetch the drop box, open its descriptor against the
/// creator's certificate, seal to the receiver key and post with the bearer. Returns the
/// status of the post, or the refusal that hid the box before there was anything to post.
async fn deposit(
    network: &Network,
    certificate: &rtk_identity::DeviceCertificate,
    url: &str,
    link: rtk_types::LinkId,
    content: &[u8],
) -> Result<u16, Outcome> {
    post_to_box(network, certificate, url, link, |descriptor| {
        let key: age::x25519::Recipient = descriptor.receiver.age_recipient.parse().unwrap();
        age::encrypt(&key, content).unwrap()
    })
    .await
}

/// A stranger's post to the box at `url`, sealed as `seal` says from the descriptor that
/// `certificate`'s device signed.
async fn post_to_box(
    network: &Network,
    certificate: &rtk_identity::DeviceCertificate,
    url: &str,
    link: rtk_types::LinkId,
    seal: impl FnOnce(&rtk_links::dropbox::OpenedDropBox) -> Vec<u8>,
) -> Result<u16, Outcome> {
    let mut open = OpenUrl::parse(url).unwrap();
    let boxed = rtk_links::client::fetch_box(network, &mut open, false)
        .await
        .map_err(|error| error.outcome())?;
    let descriptor =
        rtk_links::dropbox::open_box(&boxed, &open.fragment, None, certificate, link).unwrap();
    let bearer = descriptor.credential.expose_for_redemption();
    let post = format!(
        "{}/l/{}",
        open.fragment.origin().as_str(),
        data_encoding::BASE32_NOPAD.encode(link.as_bytes())
    );
    let mut request = rtk_net::HttpRequest::new(
        http::Method::POST,
        Destination::parse(&post).unwrap(),
        zeroize::Zeroizing::new(seal(&descriptor)),
    );
    request.headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/age"),
    );
    request.headers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&format!("Bearer {}", bearer.as_str())).unwrap(),
    );
    Ok(network
        .send(
            request,
            rtk_net::Limits {
                absolute: rtk_types::DurationMs::from_secs(65),
                ..Default::default()
            },
            rtk_net::SendProgress::default(),
        )
        .await
        .unwrap()
        .status
        .as_u16())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rtk_link_create_makes_a_drop_box_whose_deposits_the_daemon_screens() {
    let (mut daemon, up) = bootstrap().await;
    let space = up.solo.space;
    let certificate = creator(&daemon, &up).await;
    let request = LinkCreateRequest {
        passphrase_transfer: None,
        uses: Some(3),
        shortener: None,
        space,
        level: rtk_types::LinkLevel::L1,
        verb: rtk_policy::LinkVerb::Post,
        mode: rtk_policy::RetrievalMode::Repeatable,
        messages: vec![],
        expiry: rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(rtk_types::DurationMs::from_hours(2)),
        rights: vec![],
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: None,
        join: None,
        enroll: None,
    };
    read_handle(&daemon, &request).await;
    let args = serde_json::to_string(&request).unwrap();
    let (status, created) = daemon.cli(&["link", "create", "--args", &args], None).await;
    assert!(status.success(), "{created}");
    let url = created["reply"]["result"]["share_url"].as_str().unwrap();
    let link: rtk_types::LinkId =
        serde_json::from_value(created["reply"]["result"]["link"].clone()).unwrap();
    assert_eq!(created["reply"]["result"]["level"], "L1");

    let network = holder(
        daemon.state.path(),
        OpenUrl::parse(url).unwrap().fragment.origin().as_str(),
    );
    // The daemon's driver screens the stranger's deposit while the post waits, and the
    // redemption is committed only once it is in the room.
    assert_eq!(
        deposit(&network, &certificate, url, link, b"from a stranger").await,
        Ok(200)
    );
    let received = search(&daemon, space, "stranger").await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].kind, rtk_types::Kind::External);
    assert_eq!(received[0].text.as_deref(), Some("from a stranger"));
    let explained = completed(
        daemon
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Link(link),
                diagram: false,
            })
            .await,
    );
    assert_eq!(explained.registration.unwrap().redemptions, 1);
    // The box, its receiver key and its count survive a killed daemon and broker.
    daemon
        .process
        .as_ref()
        .unwrap()
        .signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!daemon.process.as_mut().unwrap().wait().await.success());
    // The restarted daemon reopens its broker by itself: nobody runs `rtk up` again.
    daemon.restart().await;
    assert_eq!(
        deposit(&network, &certificate, url, link, b"after the restart").await,
        Ok(200)
    );
    // The creator ends it; the stranger then gets the uniform not-found.
    let args = format!(r#"{{"link":"{link}"}}"#);
    let (status, _) = daemon.cli(&["link", "revoke", "--args", &args], None).await;
    assert!(status.success());
    assert_eq!(
        deposit(&network, &certificate, url, link, b"after the revocation").await,
        Err(Outcome::NotFound)
    );
}

/// Wait for the messages `query` finds in `space`.
async fn search(daemon: &Daemon, space: rtk_types::SpaceId, query: &str) -> Vec<MessageView> {
    tokio::time::timeout(support::WAIT, async {
        loop {
            let found = completed(
                daemon
                    .call::<ops::MessageSearch>(&SearchRequest {
                        space: Some(space),
                        query: query.into(),
                        page: PageRequest {
                            space: Some(space),
                            cursor: None,
                            limit: 10,
                        },
                    })
                    .await,
            );
            if !found.items.is_empty() {
                break found.items;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no message matches {query:?}"))
}

/// A secret drop box of the fixture's daemon, and what a depositor needs to post to it.
#[cfg(target_os = "linux")]
struct SecretBox {
    url: String,
    link: rtk_types::LinkId,
    network: Network,
    /// The device whose signature the box carries.
    creator: rtk_identity::DeviceCertificate,
    /// A device the receiver can authenticate. It seals to the box's custodian key, so nothing
    /// between the two can read the value.
    depositor: rtk_identity::DeviceCertificate,
}

#[cfg(target_os = "linux")]
impl SecretBox {
    /// What `rtk link create` answers.
    async fn request(fixture: &secret::Fixture, uses: u32) -> serde_json::Value {
        let metadata: SecretMetadataInput =
            serde_json::from_value(fixture.metadata(0, |_| {})).unwrap();
        let request = LinkCreateRequest {
            passphrase_transfer: None,
            uses: Some(uses),
            shortener: None,
            space: fixture.up.solo.space,
            level: rtk_types::LinkLevel::L1,
            verb: rtk_policy::LinkVerb::Post,
            mode: rtk_policy::RetrievalMode::Repeatable,
            messages: vec![],
            expiry: rtk_env::Clock::now(&rtk_env::SystemClock)
                .saturating_add(rtk_types::DurationMs::from_hours(2)),
            rights: vec![],
            gateway: None,
            approval: None,
            gateway_endpoint: None,
            secret_intake: Some(Box::new(metadata)),
            join: None,
            enroll: None,
        };
        let args = serde_json::to_string(&request).unwrap();
        fixture
            .daemon
            .cli(&["link", "create", "--args", &args], None)
            .await
            .1
    }

    async fn create(fixture: &secret::Fixture, uses: u32) -> Self {
        let created = Self::request(fixture, uses).await;
        assert_eq!(created["reply"]["status"], "completed", "{created}");
        let url = created["reply"]["result"]["share_url"].as_str().unwrap();
        let link = serde_json::from_value(created["reply"]["result"]["link"].clone()).unwrap();
        let devices = PrincipalPageRequest {
            principal: fixture.up.principal,
            cursor: None,
            limit: 64,
        };
        let devices = completed(fixture.daemon.call::<ops::DeviceList>(&devices).await);
        let device = |id| {
            devices
                .items
                .iter()
                .map(|view| view.certificate.decode().unwrap().statement)
                .find(|certificate| certificate.device == id)
                .unwrap()
        };
        let origin = OpenUrl::parse(url).unwrap().fragment.origin().clone();
        Self {
            url: url.to_owned(),
            link,
            network: holder_trusting(fixture.env.ca.cert_der().to_vec(), origin.as_str()),
            creator: device(fixture.importing),
            depositor: device(fixture.confirming),
        }
    }

    async fn post(&self, fixture: &secret::Fixture, value: &[u8]) -> Result<u16, Outcome> {
        let seal = |descriptor: &rtk_links::dropbox::OpenedDropBox| {
            let recipient: age::x25519::Recipient =
                descriptor.receiver.age_recipient.parse().unwrap();
            let deposit = rtk_links::dropbox::Deposit {
                link: self.link,
                receiver: descriptor.receiver.principal,
                depositor: Some(self.depositor.principal),
                secret: true,
                ciphertext: age::encrypt(&recipient, value).unwrap(),
            };
            let authorization = deposit
                .authorize(&self.depositor, &fixture.keys.confirming_device)
                .unwrap();
            rtk_codec::to_vec(&rtk_links::deposits::SecretDepositSubmission {
                deposit,
                authorization,
                introduction: Default::default(),
            })
            .unwrap()
        };
        post_to_box(&self.network, &self.creator, &self.url, self.link, seal).await
    }

    /// Post, and hang up once the daemon has begun to take it.
    async fn post_and_leave(&self, fixture: &secret::Fixture, value: &[u8]) {
        let before = records(fixture);
        let begun = async {
            while records(fixture) == before {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        tokio::select! {
            status = self.post(fixture, value) => {
                assert_eq!(status, Ok(200), "{}", diagnostics_of(&fixture.daemon));
            }
            () = begun => {}
            () = tokio::time::sleep(support::WAIT) => {
                panic!("the daemon begins no deposit: {}", diagnostics_of(&fixture.daemon));
            }
        }
    }
}

/// Wait until the room was told of `count` secrets that its receiver's custodian holds.
#[cfg(target_os = "linux")]
async fn notices(fixture: &secret::Fixture, count: usize) -> Vec<MessageView> {
    tokio::time::timeout(support::WAIT, async {
        loop {
            let found = search(&fixture.daemon, fixture.up.solo.space, "custodian").await;
            if found.len() >= count {
                break found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        let diagnostics = diagnostics_of(&fixture.daemon);
        panic!("the custodian holds {count} deposits: {diagnostics}")
    })
}

/// How many secrets this daemon keeps its creator's authority over.
#[cfg(target_os = "linux")]
fn records(fixture: &secret::Fixture) -> usize {
    std::fs::read_dir(fixture.daemon.state.path().join("secret-policies"))
        .map(|records| records.count())
        .unwrap_or(0)
}

/// Make every record look as if its deposit had waited for more than a week: the proposal to
/// activate it was made, and expired, that much earlier.
#[cfg(target_os = "linux")]
fn age_proposals(fixture: &secret::Fixture) {
    const FIELD: &[u8] = b"\x06expiry";
    let earlier = rtk_types::DurationMs::from_days(8).as_millis();
    let records = fixture.daemon.state.path().join("secret-policies");
    for record in std::fs::read_dir(records).unwrap() {
        let path = record.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        let (mut aged, mut rest, mut changed) = (Vec::new(), bytes.as_slice(), 0);
        while let Some(at) = rest.windows(FIELD.len()).position(|bytes| bytes == FIELD) {
            let (before, after) = rest.split_at(at + FIELD.len());
            aged.extend_from_slice(before);
            rest = after;
            let expiry = rtk_codec::read_uvarint(&mut rest).unwrap();
            rtk_codec::write_uvarint(&mut aged, expiry - earlier);
            changed += 1;
        }
        aged.extend_from_slice(rest);
        assert_eq!(changed, 1, "one proposal in {}", path.display());
        let replacement = path.with_extension("aged");
        std::fs::write(&replacement, aged).unwrap();
        std::fs::rename(replacement, path).unwrap();
    }
}

/// The proposal that a notice of a held deposit names.
#[cfg(target_os = "linux")]
async fn proposed(fixture: &secret::Fixture, notice: &MessageView) -> rtk_proto::Proposal {
    let text = notice.text.as_deref().unwrap();
    let proposal = text
        .split(|c: char| c.is_whitespace())
        .find(|word| word.starts_with("proposal:"))
        .expect("the notice ends with the activation it needs")
        .parse()
        .unwrap();
    let request = ProposalRequest { proposal };
    completed(fixture.daemon.call::<ops::ProposalGet>(&request).await)
        .proposal
        .decode()
        .unwrap()
}

/// A custodian that cannot write says nothing about what waits for it: every deposit is still
/// there once it can, however long that took, and one whose box ended meanwhile leaves nothing
/// behind.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_wait_for_a_custodian_that_cannot_take_them() {
    use rtk_testkit::canary::Canary;
    build_binaries().await;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    // The link's requested capacity is separate from this epoch's import allowance.
    let boxed = SecretBox::create(&fixture, 6).await;
    let ended = SecretBox::create(&fixture, 3).await;
    fixture
        .restart(Some("custodian.commit.after_v_authorization=error"))
        .await;
    // As strong as the box declares: a weaker value is refused for good.
    let value = || Canary::generate(&mut rand_core::OsRng);
    for _ in 0..2 {
        boxed.post_and_leave(&fixture, value().value()).await;
    }
    ended.post_and_leave(&fixture, value().value()).await;
    // Time for several passes of the daemon over them.
    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    assert_eq!(records(&fixture), 3, "{}", diagnostics_of(&fixture.daemon));
    let intake = format!("drop-boxes/{}.json", ended.link.to_bare_string());
    let intake = fixture.daemon.state.path().join(intake);
    assert!(intake.exists());
    let args = format!(r#"{{"link":"{}"}}"#, ended.link);
    let (status, revoked) = fixture
        .daemon
        .cli(&["link", "revoke", "--args", &args], None)
        .await;
    assert!(status.success(), "{revoked}");
    age_proposals(&fixture);
    fixture.restart(None).await;
    for notice in notices(&fixture, 2).await {
        let proposal = proposed(&fixture, &notice).await;
        let confirmation = fixture.confirm(&proposal).await;
        completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    }
    tokio::time::timeout(support::WAIT, async {
        while records(&fixture) != 2 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the ended box's deposit is gone"));
    // Nor is what the daemon kept to receive for it.
    assert!(!intake.exists());
    fixture.stop().await;
    let names = rtk_testkit::unportable_names(fixture.daemon.state.path()).unwrap();
    assert!(names.is_empty(), "{names:?}");
}

/// §13.5, §7.11: a stranger's sealed secret goes to the receiver's custodian, never into the
/// daemon's messages, and is usable only after the creator activates it.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_drop_box_deposit_is_held_by_the_custodian_until_its_creator_activates_it() {
    use rtk_testkit::canary::Canary;
    build_binaries().await;
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let space = fixture.up.solo.space;
    let boxed = SecretBox::create(&fixture, 2).await;
    // Lose the receiver after the custodian has durably staged the value but
    // before the broker hears from it. Nobody resubmits the deposit.
    fixture.restart(Some("secret.deposit.imported=crash")).await;
    boxed.post_and_leave(&fixture, canary.value()).await;
    tokio::time::timeout(support::WAIT, async {
        while fixture
            .daemon
            .process
            .as_mut()
            .unwrap()
            .child
            .try_wait()
            .unwrap()
            .is_none()
        {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        diagnostics_of(&fixture.daemon).contains("rtk failpoint secret.deposit.imported: crash")
    );
    fixture.restart(None).await;

    // The room learns that a value is held and which proposal activates it, never the value.
    let notice = notices(&fixture, 1).await.remove(0);
    let text = notice.text.as_deref().unwrap();
    assert!(
        !text
            .as_bytes()
            .windows(canary.value().len())
            .any(|w| w == canary.value())
    );
    let proposal = proposed(&fixture, &notice).await;
    let (policy, _) = rtkd_core::ops::secret::activation_decision(&proposal.decision).unwrap();
    let handle = policy.handle;
    let confirmation = fixture.confirm(&proposal).await;
    let activated = completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    assert_eq!(activated.generation, rtk_types::Generation(1));
    let held = completed(
        fixture
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle })
            .await,
    );
    assert_eq!(held.handle.decode().unwrap().id(), handle);
    // The final effect: the deposited value is the one the receiver's custodian now uses.
    let mount = format!("CREDENTIAL={handle}@{}", fixture.api.origin());
    let pinned = fixture.api.origin();
    let (status, reply) = fixture
        .daemon
        .cli(
            &[
                "run",
                "--secret",
                &mount,
                "--",
                "/usr/bin/sh",
                "-c",
                "curl --fail --silent -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"",
                "sh",
                &pinned,
            ],
            None,
        )
        .await;
    assert!(
        status.success(),
        "{reply}; {}",
        diagnostics_of(&fixture.daemon)
    );
    assert_eq!(fixture.api.authorized(), 1);

    // A value too weak for the ceiling the box declares (§7.11 "Q_L") is refused at once. Its
    // poster is told, nothing of it stays, and it takes no use of the box.
    let before = records(&fixture);
    let weak = boxed.post(&fixture, b"correct horse battery staple").await;
    assert!(matches!(weak, Err(Outcome::NotFound) | Ok(404)), "{weak:?}");
    assert_eq!(records(&fixture), before);

    // A poster that hangs up before the daemon took its deposit leaves it to the receiver, and
    // keeps nothing of the creator's waiting.
    let left = Canary::generate(&mut rand_core::OsRng);
    boxed.post_and_leave(&fixture, left.value()).await;
    let sent = MessageSendRequest {
        automatic: None,
        role_mentions: Vec::new(),
        space,
        thread: None,
        text: "ordinarymessage".into(),
        idempotency_key: rtk_types::RequestId::from_bytes([71; 16]),
        reply_to: None,
        quote: None,
        mentions: Vec::new(),
        refs: Vec::new(),
        attachments: Vec::new(),
        wake: rtk_types::WakeLevel::None,
        wake_targets: Vec::new(),
        retention: None,
        burn: None,
        derivative_policy: None,
    };
    let started = tokio::time::Instant::now();
    fixture.daemon.call::<ops::MessageSend>(&sent).await;
    search(&fixture.daemon, space, "ordinarymessage").await;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "the creator's own send waited {:?}",
        started.elapsed()
    );
    // It is redeemed and announced with nobody there to be told.
    notices(&fixture, 2).await;
    assert_eq!(records(&fixture), before + 1);
    // The box's two uses are gone.
    let late = boxed.post(&fixture, b"one too many").await;
    assert!(matches!(late, Err(Outcome::NotFound) | Ok(404)), "{late:?}");
    fixture.stop().await;
}

#[cfg(target_os = "linux")]
fn diagnostics_of(daemon: &Daemon) -> String {
    String::from_utf8_lossy(&daemon.process.as_ref().unwrap().stderr()).into_owned()
}
