//! Links and pastes through the shipped binaries (PRD §13.4, §13.5, §13.10): `rtk` talks to
//! `rtkd`, whose embedded broker serves the box, and a holder opens it with only the URL.
#![cfg(unix)]
mod support;

use rtk_api::{dto::*, ops};
use rtk_links::{linkbox, urls::OpenUrl};
use rtk_net::{Destination, InternalDestination, Network, NetworkPolicy, Protocol};
use rtk_types::Outcome;
use std::sync::Arc;
use support::{Daemon, completed};

async fn bootstrap() -> (Daemon, UpResult) {
    // Finish both builds before starting a daemon that re-execs itself as the broker.
    support::binary("rtk-cli", "rtk").await;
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
    let ca = std::fs::read(state.join("broker/tls.der")).unwrap();
    let tls = rtk_net::tls::ClientTls::new(
        rtk_net::tls::TrustRoots::Private(vec![ca.into()]),
        None,
        None,
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    Network::new(policy, Arc::new(rtk_net::SystemDns::new().unwrap()), tls)
}

/// What a holder gets from `url`: the decrypted bytes whose provenance names a device the
/// creating principal really has, or the outcome of the refusal.
async fn open(
    daemon: &Daemon,
    url: &str,
    redeem: bool,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, Outcome> {
    use rtk_types::HasOutcome;
    let mut open = OpenUrl::parse(url).unwrap();
    let network = holder(daemon.state.path(), open.fragment.origin().as_str());
    let boxed = rtk_links::client::fetch_box(&network, &mut open, redeem)
        .await
        .map_err(|error| error.outcome())?;
    let passphrase = passphrase.map(|text| rtk_crypto::Passphrase::new(text.to_owned()));
    let unverified = linkbox::decrypt(&boxed, &open.fragment, passphrase.as_ref())
        .map_err(|error| error.outcome())?;
    let (principal, device) = unverified.creator_hint();
    let devices = completed(
        daemon
            .call::<ops::DeviceList>(&PrincipalPageRequest {
                principal,
                cursor: None,
                limit: 64,
            })
            .await,
    );
    let certificate = devices
        .items
        .into_iter()
        .map(|view| view.certificate.decode().unwrap().statement)
        .find(|certificate| certificate.device == device)
        .expect("the creating device is one of the creator's devices");
    let link = rtk_links::urls::PublicLinkUrl::parse(open.destination().url())
        .unwrap()
        .id();
    let opened = unverified
        .verify(&certificate, link)
        .map_err(|error| error.outcome())?;
    Ok(opened.content.to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rtk_paste_prints_a_url_that_opens_once_and_a_passphrase_makes_it_l2() {
    let (daemon, _) = bootstrap().await;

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
    // A GET shows instructions and consumes nothing; the one POST returns the pasted bytes.
    assert!(open(&daemon, url, false, None).await.is_err());
    assert_eq!(open(&daemon, url, true, None).await.unwrap(), content);
    assert_eq!(
        open(&daemon, url, true, None).await.unwrap_err(),
        Outcome::NotFound,
        "the box is deleted after the first confirmed redemption"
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
    assert!(open(&daemon, url, false, None).await.is_err());
    assert_eq!(
        open(&daemon, url, false, Some(passphrase)).await.unwrap(),
        b"second paste"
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
    assert_eq!(items.len(), 2);
    let link = secured["reply"]["result"]["link"].as_str().unwrap();
    let args = format!(r#"{{"link":"{link}"}}"#);
    let (status, _) = daemon.cli(&["link", "revoke", "--args", &args], None).await;
    assert!(status.success());
    assert_eq!(
        open(&daemon, url, false, Some(passphrase))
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
    daemon: &Daemon,
    principal: rtk_types::PrincipalId,
    url: &str,
    link: rtk_types::LinkId,
    content: &[u8],
) -> Result<u16, Outcome> {
    let mut open = OpenUrl::parse(url).unwrap();
    let network = holder(daemon.state.path(), open.fragment.origin().as_str());
    let boxed = rtk_links::client::fetch_box(&network, &mut open, false)
        .await
        .map_err(|error| rtk_types::HasOutcome::outcome(&error))?;
    let devices = completed(
        daemon
            .call::<ops::DeviceList>(&PrincipalPageRequest {
                principal,
                cursor: None,
                limit: 64,
            })
            .await,
    );
    let certificate = devices.items[0].certificate.decode().unwrap().statement;
    let descriptor =
        rtk_links::dropbox::open_box(&boxed, &open.fragment, None, &certificate, link).unwrap();
    let bearer = descriptor.credential.expose_for_redemption();
    let post = format!(
        "{}/l/{}",
        open.fragment.origin().as_str(),
        data_encoding::BASE32_NOPAD.encode(link.as_bytes())
    );
    let mut request = rtk_net::HttpRequest::new(
        http::Method::POST,
        Destination::parse(&post).unwrap(),
        zeroize::Zeroizing::new(descriptor.seal_external(content).unwrap().ciphertext),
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
    let principal = up.principal;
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
    };
    let args = serde_json::to_string(&request).unwrap();
    let (status, created) = daemon.cli(&["link", "create", "--args", &args], None).await;
    assert!(status.success(), "{created}");
    let url = created["reply"]["result"]["share_url"].as_str().unwrap();
    let link: rtk_types::LinkId =
        serde_json::from_value(created["reply"]["result"]["link"].clone()).unwrap();
    assert_eq!(created["reply"]["result"]["level"], "L1");

    // The daemon's driver screens the stranger's deposit while the post waits, and the
    // redemption is committed only once it is in the room.
    assert_eq!(
        deposit(&daemon, principal, url, link, b"from a stranger").await,
        Ok(200)
    );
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
    daemon.restart().await;
    let (status, _) = daemon.cli(&["up"], None).await;
    assert!(status.success(), "rtk up reopens the local broker");
    assert_eq!(
        deposit(&daemon, principal, url, link, b"after the restart").await,
        Ok(200)
    );
    // The creator ends it; the stranger then gets the uniform not-found.
    let args = format!(r#"{{"link":"{link}"}}"#);
    let (status, _) = daemon.cli(&["link", "revoke", "--args", &args], None).await;
    assert!(status.success());
    assert_eq!(
        deposit(&daemon, principal, url, link, b"after the revocation").await,
        Err(Outcome::NotFound)
    );
}
